//! A separate same-binary Guest role: private per-cap crypto, never an ordinary Member Node.
use super::super::{
    NodeEvent,
    event::GuestCapStatus,
    runtime::{commands, decode, emit, hex, keys, number, text, wait, wall},
    tcp,
};
use super::{
    bundle::{self, Proof, refresh as credentials},
    mapping,
};
use crate::{fs::read_protected as protected, stream::Framed, tcp::Carrier};
use bee_core::{
    Error, Result,
    control::{ControlSender, Payload},
    identity::Identity,
    label::Labels,
    service::{
        Kind, Record, RecordClaims,
        channel::VerifiedGuestContext,
        grant::{Capability, Consent, guest_id},
        guest::credential_version,
        guest_control,
        guest_control::refresh::{LIFETIME, Status},
        leaf::{Endpoint, Mapping},
        link::{Env, Link},
    },
};
use bee_local_config::identity;
use bee_local_config::journal::Journal;
use bee_local_config::toml_config::ConfigValue;
use bee_platform::host::guest::Network;
use bee_platform::tun::Tun;
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr, TcpStream},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
// Keep every unvisited/current cap owned by final cleanup when one operation fails.
fn poll_caps<T>(
    caps: &mut Vec<T>,
    mut operation: impl FnMut(&mut T) -> Result<bool>,
) -> Result<()> {
    for _ in 0..caps.len() {
        let mut cap = caps.remove(0);
        match operation(&mut cap) {
            Ok(true) => caps.push(cap),
            Ok(false) => {}
            Err(error) => {
                caps.push(cap);
                return Err(error);
            }
        }
    }
    Ok(())
}
fn bad() -> Error {
    Error::Invalid("BAD_GUEST_CONFIG_OR_COMMAND")
}

enum GuestCommand {
    Status,
    StopCap { index: usize },
    Stop,
}

impl GuestCommand {
    fn parse(bytes: &[u8]) -> Result<Self> {
        let value: Value = serde_json::from_slice(bytes).map_err(|_| bad())?;
        match text(&value, "op")? {
            "status" => {
                keys(&value, &["op"])?;
                Ok(Self::Status)
            }
            "stop_cap" => {
                keys(&value, &["op", "index"])?;
                let index = usize::try_from(number(&value, "index")?).map_err(|_| bad())?;
                Ok(Self::StopCap { index })
            }
            "stop" => {
                keys(&value, &["op"])?;
                Ok(Self::Stop)
            }
            _ => Err(Error::Guest(bee_core::GuestError::CommandNotAllowed)),
        }
    }
}

impl GuestCapStatus {
    fn capture(cap: &Cap) -> Self {
        Self {
            index: cap.proof.index,
            grant: hex(&cap.ctx.grant_id()),
            ready: cap.ready,
            direction: cap.ctx.capability().direction,
            port: cap.mapping.target_port(),
            guest4: cap.mapping.guest4(),
            member4: cap.mapping.member4(),
            guest6: cap.mapping.guest6(),
            member6: cap.mapping.member6(),
            proxies: cap.proxies.len(),
            healthy_backends: cap
                .proxies
                .values()
                .map(|p| p.stats().healthy_backends)
                .sum(),
            backpressure_drops: cap.backpressure_drops,
            consent: cap.ctx.consent_id().map(|id| hex(&id)),
        }
    }
}
/// A stale snapshot is recoverable only while a remint still lands soon: past this window the
/// authority itself is unreachable and the cap reports its original error instead of spinning.
const REAUTHORIZE_GRACE_MS: u64 = 2_000;

const PULL_INTERVAL_MS: u64 = 10_000;
const PULL_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct Dial {
    endpoint: SocketAddr,
    source: Option<SocketAddr>,
    peer: [u8; 32],
    #[cfg(target_os = "linux")]
    permit: Option<crate::permit::HostPermit>,
}

impl Dial {
    fn connect(self, now: u64) -> Result<Carrier> {
        #[cfg(target_os = "linux")]
        if let Some(permit) = self.permit {
            let mut frames = crate::stream::native_client(
                &permit,
                self.source.ok_or_else(bad)?,
                self.peer,
                self.endpoint,
                now,
            )?
            .into_guest();
            let local = frames.local_addr()?;
            let remote = frames.peer_addr()?;
            return Ok(Carrier::Native {
                frames: Box::new(frames),
                local,
                remote,
            });
        }
        let _ = (self.source, self.peer);
        let socket = TcpStream::connect_timeout(&self.endpoint, Duration::from_secs(2))?;
        Ok(Carrier::Lab(Framed::guest(socket, now)?))
    }

    fn open(self, mapping: Mapping, (pid, inode): (u32, u64), now: u64) -> ConnectJob {
        crate::runtime::handle().spawn_blocking(move || {
            let carrier = self.connect(now)?;
            let network = Network::open(pid, inode, mapping, Endpoint::Guest)?;
            Ok((network, carrier))
        })
    }
}

type ConnectJob = tokio::task::JoinHandle<Result<(Network, Carrier)>>;

#[derive(Default)]
struct Freshness {
    expires: u64,
    deadline: u64,
}

impl Freshness {
    fn active(&self, wall: u64, now: u64) -> bool {
        wall < self.expires && now < self.deadline
    }
}

struct Managed {
    scope: credentials::Scope,
    floor: credentials::Floor,
    lineage: [u8; 32],
    minimum: [u64; 2],
    dial: Dial,
    known: [u8; 32],
    freshness: Freshness,
    next: u64,
    job: Option<tokio::task::JoinHandle<Result<credentials::Update>>>,
}

impl Drop for Managed {
    fn drop(&mut self) {
        if let Some(job) = self.job.take() {
            job.abort();
        }
    }
}

impl Managed {
    fn proof(
        &self,
        update: &credentials::Update,
        roots: &[[u8; 32]],
        (wall, now): (u64, u64),
    ) -> Result<Proof> {
        let value: ConfigValue = serde_json::from_slice(&update.bundle).map_err(|_| bad())?;
        let proof = Proof::read(
            &value,
            self.scope.network,
            roots.to_vec(),
            self.scope.guest,
            wall,
            now,
        )?;
        let version = credential_version(&proof.grant);
        if version < self.minimum
            || version != update.reply.version
            || proof.index != usize::from(self.scope.index)
            || proof
                .descriptor
                .lineage(self.scope.network, &proof.grant.origin)
                != self.lineage
        {
            return Err(Error::Guest(bee_core::GuestError::CredentialScope));
        }
        Ok(proof)
    }

    async fn poll(
        &mut self,
        identity: &Arc<Identity>,
        start: Instant,
        now: u64,
    ) -> Option<credentials::Update> {
        if self.job.as_ref().is_some_and(|job| job.is_finished()) {
            return self.job.take()?.await.ok()?.ok();
        }
        if self.job.is_none() && now >= self.next {
            let identity = Arc::clone(identity);
            let dial = self.dial.clone();
            let (scope, known) = (self.scope, self.known);
            self.next = now.saturating_add(PULL_INTERVAL_MS);
            self.job = Some(crate::runtime::handle().spawn(async move {
                tokio::time::timeout(PULL_TIMEOUT, async move {
                    let carrier = tokio::task::spawn_blocking(move || dial.connect(now))
                        .await
                        .map_err(|_| Error::Guest(bee_core::GuestError::ConnectWorkerFailed))??;
                    credentials::fetch(carrier, &identity, scope, known, start, now).await
                })
                .await
                .map_err(|_| Error::Guest(bee_core::GuestError::CredentialDeadline))?
            }));
        }
        None
    }
}

struct GuestRun<'a> {
    identity: &'a Arc<Identity>,
    roots: &'a [[u8; 32]],
    namespace: (u32, u64),
    start: Instant,
}

struct Waiting {
    dial: Dial,
    managed: Managed,
    backend: Option<LocalBackend>,
}

#[derive(Clone, Copy)]
struct LocalBackend {
    id: [u8; 16],
    address: SocketAddr,
}

impl LocalBackend {
    fn read(value: &GuestCapConfig, cap: Capability) -> Result<Option<Self>> {
        if cap.direction != 3 {
            if value.local_service.is_some() || value.backend.is_some() {
                return Err(bad());
            }
            return Ok(None);
        }
        let id = decode::<16>(value.local_service.as_deref().ok_or_else(bad)?)?;
        let address: SocketAddr = value
            .backend
            .as_deref()
            .ok_or_else(bad)?
            .parse()
            .map_err(|_| bad())?;
        if !address.ip().is_loopback() || address.port() != cap.port {
            return Err(Error::Guest(
                bee_core::GuestError::ExplicitLocalMappingRequired,
            ));
        }
        Ok(Some(Self { id, address }))
    }
}

fn consent(
    proof: &mut Proof,
    local: [u8; 16],
    identity: &Identity,
    journal: &mut Journal,
    (wall, now): (u64, u64),
) -> Result<()> {
    let capability = proof.descriptor.capabilities[proof.index];
    let sequence = journal.reserve(1)?.start;
    let consent = Consent {
        grant: proof.grant.id()?,
        local_service: local,
        member: capability.member,
        port: capability.port,
        revision: sequence,
        mapping_nonce: bee_core::random()?,
    };
    let record = Record::signed(
        identity,
        RecordClaims {
            kind: Kind::GuestConsent,
            network: proof.grant.claims.network,
            issuer_revision: 0,
            sequence,
            issued: wall,
            not_before: wall,
            expires: proof.grant.claims.expires,
        },
        consent.encode_body()?,
    )?;
    proof.admit_consent(record, local, wall, now)
}

fn update_freshness(update: &credentials::Update, wall: u64, now: u64) -> Result<Freshness> {
    let expires = update.reply.expires;
    let deadline = update.requested_at.saturating_add(LIFETIME * 1000);
    let freshness = Freshness { expires, deadline };
    if !freshness.active(wall, now) {
        return Err(Error::Guest(bee_core::GuestError::CredentialExpired));
    }
    Ok(freshness)
}

struct Cap {
    proof: Proof,
    link: Option<Link>,
    io: Option<Carrier>,
    ctx: VerifiedGuestContext,
    mapping: Mapping,
    handshake: [u8; 16],
    retry: u8,
    /// Monotonic start of the bounded reauthorization retry; never a carrier failure.
    reauth_since: Option<u64>,
    ready: bool,
    started: u64,
    backend: Option<SocketAddr>,
    proxies: BTreeMap<bool, tcp::Proxy>,
    network: Option<Network>,
    backpressure_drops: u64,
    dial: Dial,
    managed: Option<Managed>,
    connecting: Option<(Mapping, ConnectJob)>,
    next_connect: u64,
}
fn env<'a>(
    identity: &'a Identity,
    sender: &'a mut ControlSender,
    labels: &'a mut Labels,
) -> Env<'a> {
    Env {
        identity,
        sender,
        labels,
    }
}
impl Cap {
    fn staged(
        proof: Proof,
        ctx: VerifiedGuestContext,
        mapping: Mapping,
        dial: Dial,
        backend: Option<LocalBackend>,
        managed: Option<Managed>,
    ) -> Self {
        Self {
            proof,
            ctx,
            mapping,
            dial,
            managed,
            backend: backend.map(|backend| backend.address),
            link: None,
            io: None,
            handshake: [0; 16],
            retry: 0,
            reauth_since: None,
            ready: false,
            started: 0,
            proxies: BTreeMap::new(),
            network: None,
            backpressure_drops: 0,
            connecting: None,
            next_connect: 0,
        }
    }

    fn attach(
        &mut self,
        env: &mut Env<'_>,
        (network, io): (Network, Carrier),
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.link = Some(Link::initiate(
            env,
            &self.ctx,
            self.proof.admission()?,
            wall,
            now,
        )?);
        self.io = Some(io);
        self.network = Some(network);
        self.initial_frames(env, wall, now)
    }

    fn initial_frames(&mut self, env: &mut Env<'_>, wall: u64, now: u64) -> Result<()> {
        let frames = self
            .link
            .as_mut()
            .expect("new link")
            .drain_outgoing(env, &self.ctx, wall, now)?;
        let first = frames.first().ok_or_else(bad)?;
        let parsed = bee_wire::envelope::SignedFrame::decode(first, guest_control::FRAME_MAX)?;
        let (signal, _) =
            bee_wire::guest::decode_signal_with_limit(parsed.payload, guest_control::FRAME_MAX)?;
        let Payload::Signal { id: handshake, .. } = signal else {
            return Err(bad());
        };
        self.handshake = handshake;
        self.retry = 0;
        self.reauth_since = None;
        self.started = now;
        let io = self
            .io
            .as_mut()
            .ok_or(Error::Guest(bee_core::GuestError::CapClosed))?;
        for frame in frames {
            io.charge_control()?;
            io.enqueue(&frame)?;
        }
        Ok(())
    }

    fn apply_update(
        &mut self,
        managed: &mut Managed,
        update: credentials::Update,
        run: &GuestRun<'_>,
        (env, journal): (&mut Env<'_>, &mut Journal),
        (wall, now): (u64, u64),
        occupied: &[Option<Mapping>; 4],
    ) -> Result<()> {
        let reply = update.reply;
        if reply.status.withdrawn() {
            let persisted = managed.floor.accept(reply, [0; 32]);
            if matches!(
                persisted,
                Err(Error::Guest(bee_core::GuestError::CredentialRollback))
            ) {
                return persisted;
            }
            managed.freshness = Freshness::default();
            return self.close(env, wall, now).and(persisted);
        }
        let freshness = update_freshness(&update, wall, now)?;
        if reply.status == Status::Current {
            let mut proof = managed.proof(&update, run.roots, (wall, now))?;
            let grant = proof.grant.id()?;
            let new_grant = grant != self.ctx.grant_id();
            if let Some(local) = self.proof.local {
                if new_grant {
                    // Exact same lineage and cap were verified before signing replacement Consent.
                    consent(&mut proof, local, run.identity, journal, (wall, now))?;
                } else if let Some(record) = &self.proof.consent {
                    proof.admit_consent(record.clone(), local, wall, now)?;
                }
            }
            let ctx = proof.context(wall, now)?;
            if ctx.guest_addresses().is_none() {
                return Err(Error::Guest(bee_core::GuestError::CredentialNoAddresses));
            }
            let mapping = Mapping::new(&ctx)?;
            if mapping != self.mapping
                && occupied.iter().enumerate().any(|(index, other)| {
                    index != proof.index && other.is_some_and(|other| collide(other, mapping))
                })
            {
                return Err(Error::Guest(bee_core::GuestError::MappingCollision));
            }
            managed.floor.accept(reply, grant)?;
            if new_grant || mapping != self.mapping {
                // The old carrier and routes retire as a unit before staging the new mapping.
                self.close(env, wall, now)?;
                self.mapping = mapping;
            }
            self.ctx = ctx;
            self.proof = proof;
            managed.known = reply.digest;
        } else {
            if reply.version != credential_version(&self.proof.grant) {
                return Err(Error::Guest(bee_core::GuestError::CredentialScope));
            }
            managed.floor.accept(reply, self.ctx.grant_id())?;
        }
        managed.freshness = freshness;
        Ok(())
    }

    async fn managed_tick(
        &mut self,
        run: &GuestRun<'_>,
        env: &mut Env<'_>,
        journal: &mut Journal,
        (wall, now): (u64, u64),
        occupied: &[Option<Mapping>; 4],
    ) -> Result<()> {
        let Some(mut managed) = self.managed.take() else {
            return Ok(());
        };
        let result: Result<()> = async {
            if let Some(update) = managed.poll(run.identity, run.start, now).await {
                // Failure retains at most the old proof's deadline; a signed revocation already
                // cleared the local lease before any failing disk write.
                self.apply_update(
                    &mut managed,
                    update,
                    run,
                    (env, journal),
                    (wall, now),
                    occupied,
                )?;
            }
            if managed.floor.terminal() {
                return Ok(());
            }
            let fresh = managed.freshness.active(wall, now);
            if !fresh && self.io.is_some() {
                self.close(env, wall, now)?;
            }
            if self
                .connecting
                .as_ref()
                .is_some_and(|(_, job)| job.is_finished())
            {
                let (mapping, job) = self.connecting.take().expect("finished connect");
                if let Ok(Ok((network, io))) = job.await
                    && fresh
                    && mapping == self.mapping
                {
                    self.reauthorize(wall, now)?;
                    self.attach(env, (network, io), wall, now)?;
                }
            }
            if fresh && self.io.is_none() && self.connecting.is_none() && now >= self.next_connect {
                self.next_connect = now.saturating_add(2_000);
                self.connecting = Some((
                    self.mapping,
                    self.dial.clone().open(self.mapping, run.namespace, now),
                ));
            }
            Ok(())
        }
        .await;
        self.managed = Some(managed);
        result
    }

    fn close(&mut self, env: &mut Env<'_>, wall: u64, now: u64) -> Result<()> {
        for proxy in self.proxies.values() {
            proxy.cancel();
        }
        self.proxies.clear();
        if let Some(mut link) = self.link.take() {
            let _ = link.close(env, &self.ctx, wall, now);
        }
        self.io.take();
        self.ready = false;
        let result = self
            .network
            .as_mut()
            .map(Network::abort_sockets)
            .transpose();
        self.network.take();
        result?;
        Ok(())
    }
    fn check_carrier(&mut self) -> Result<()> {
        let io = self
            .io
            .as_mut()
            .ok_or(Error::Guest(bee_core::GuestError::CapClosed))?;
        #[cfg(target_os = "linux")]
        if let Some(permit) = &self.dial.permit {
            let Carrier::Native { frames, .. } = io else {
                return Err(Error::Guest(bee_core::GuestError::NativeContextMismatch));
            };
            if !permit.shares_state(frames.permit()) {
                return Err(Error::Guest(bee_core::GuestError::NativeContextMismatch));
            }
            frames.check_live()?;
        }
        let _ = io;
        Ok(())
    }
    fn drain(&mut self, env: &mut Env<'_>, wall: u64, now: u64) -> Result<()> {
        self.check_carrier()?;
        let link = self.link.as_mut().expect("open carrier has a link");
        for frame in link.drain_outgoing(env, &self.ctx, wall, now)? {
            let io = self
                .io
                .as_mut()
                .ok_or(Error::Guest(bee_core::GuestError::CapClosed))?;
            if bee_wire::classify(&frame) == bee_wire::FrameKind::Control {
                io.charge_control()?;
            }
            io.enqueue(&frame)?;
        }
        Ok(())
    }
    /// Remint from current authority. Only a context that still yields this cap's installed leaf
    /// pair becomes authoritative, and a refused remint keeps the previous snapshot so final
    /// cleanup can still retire the Labels that snapshot authorized.
    fn reauthorize(&mut self, wall: u64, now: u64) -> Result<()> {
        let ctx = self.proof.context(wall, now)?;
        if Mapping::new(&ctx)? != self.mapping {
            return Err(Error::Guest(bee_core::GuestError::MappingChanged));
        }
        self.ctx = ctx;
        Ok(())
    }
    fn refresh(&mut self, env: &mut Env<'_>, wall: u64, now: u64) -> Result<()> {
        self.check_carrier()?;
        self.reauthorize(wall, now)?;
        let link = self.link.as_mut().expect("open carrier has a link");
        link.tick(env, &self.ctx, wall, now)?;
        self.ready = link.ready(env, &self.ctx, wall, now)?;
        Ok(())
    }
    /// Runs one operation that needs current authority. `Ok(())` also covers a round paused by a
    /// stale snapshot: the cap keeps its session, both paths and every Label, and the next round
    /// remints instead of reconnecting a healthy carrier.
    fn retriable(
        &mut self,
        now: u64,
        operation: impl FnOnce(&mut Self) -> Result<()>,
    ) -> Result<()> {
        match operation(self) {
            Ok(()) => {
                self.reauth_since = None;
                Ok(())
            }
            Err(error) if Link::needs_reauth(&error) => {
                self.ready = false;
                let pending = *self.reauth_since.get_or_insert(now);
                if now.saturating_sub(pending) < REAUTHORIZE_GRACE_MS {
                    Ok(())
                } else {
                    Err(error)
                }
            }
            Err(error) => Err(error),
        }
    }
    fn deliver(
        &mut self,
        env: &mut Env<'_>,
        wall: u64,
        now: u64,
        mut write: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<bool> {
        self.check_carrier()?;
        let link = self.link.as_mut().expect("open carrier has a link");
        while let Some(packet) = link.peek_received(env, &self.ctx, wall, now)? {
            match write(packet) {
                Ok(()) => {
                    link.take_received(env, &self.ctx, wall, now)?;
                }
                Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    return Ok(false);
                }
                Err(error) => return Err(error),
            }
        }
        Ok(true)
    }
    fn poll(&mut self, env: &mut Env<'_>, tun: &mut Tun, wall: u64, now: u64) -> Result<()> {
        self.retriable(now, |cap| cap.poll_authorized(env, tun, wall, now))
    }
    fn poll_authorized(
        &mut self,
        env: &mut Env<'_>,
        tun: &mut Tun,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.refresh(env, wall, now)?;
        if !self.ready && now.saturating_sub(self.started) >= 10000 {
            return Err(Error::Guest(bee_core::GuestError::HandshakeDeadline));
        }
        self.drain(env, wall, now)?;
        if !self.deliver(env, wall, now, |packet| tun.write_packet(packet))? {
            return Ok(());
        }
        let link = self.link.as_mut().expect("open carrier has a link");
        for frame in self
            .io
            .as_mut()
            .ok_or(Error::Guest(bee_core::GuestError::CapClosed))?
            .poll(now)?
        {
            match bee_wire::classify(&frame) {
                bee_wire::FrameKind::Cookie => {
                    let retry = bee_wire::cookie::Retry::decode(&frame)?;
                    let bucket = wall / 10;
                    if self.retry >= 3
                        || retry.handshake != self.handshake
                        || !(u64::from(retry.bucket) == bucket
                            || u64::from(retry.bucket).checked_add(1) == Some(bucket))
                    {
                        return Err(Error::Invalid("GUEST_BAD_RETRY"));
                    }
                    self.retry += 1;
                    link.apply_retry(env, &self.ctx, retry.cookie, wall, now)?;
                }
                bee_wire::FrameKind::Control => {
                    let io = self.io.as_ref().expect("carrier checked");
                    link.handle_control_if(
                        env,
                        &self.ctx,
                        &frame,
                        wall,
                        now,
                        || Ok(()),
                        || io.charge_control(),
                    )?;
                }
                bee_wire::FrameKind::Data => link.handle_data(env, &self.ctx, &frame, wall, now)?,
                _ => return Err(Error::Guest(bee_core::GuestError::FrameNotAllowed)),
            }
        }
        self.ready = link.ready(env, &self.ctx, wall, now)?;
        // The authoritative Member ledger charged these bytes before placing them on the carrier.
        self.deliver(env, wall, now, |packet| tun.write_packet(packet))?;
        self.drain(env, wall, now)
    }
    fn proxies(&mut self, pid: u32, inode: u64) -> Result<()> {
        if !self.ready {
            for proxy in self.proxies.values() {
                proxy.cancel();
            }
            self.proxies.clear();
            return Ok(());
        }
        let capability = self.ctx.capability();
        if capability.direction != 3 {
            return Ok(());
        }
        for v6 in [false, true] {
            let local: IpAddr = if v6 {
                self.mapping.guest6().into()
            } else {
                self.mapping.guest4().into()
            };
            let listen = SocketAddr::new(local, capability.port);
            let backend = self.backend.ok_or_else(bad)?;
            if let Some(proxy) = self.proxies.get(&v6) {
                mapping::renew(proxy, backend)?;
            } else {
                let proxy = mapping::proxy(
                    pid,
                    inode,
                    listen,
                    backend,
                    self.ctx.connection_share(),
                    self.ctx.rate_share(),
                )?;
                self.proxies.insert(v6, proxy);
            }
        }
        Ok(())
    }
}
fn collide(a: Mapping, b: Mapping) -> bool {
    [a.guest4(), a.member4()]
        .iter()
        .any(|ip| [b.guest4(), b.member4()].contains(ip))
        || [a.guest6(), a.member6()]
            .iter()
            .any(|ip| [b.guest6(), b.member6()].contains(ip))
}
fn selected(mapping: Mapping, packet: &[u8]) -> bool {
    match packet.first().map(|b| b >> 4) {
        Some(4) if packet.len() >= 20 => {
            packet[12..16] == mapping.guest4().octets()
                && packet[16..20] == mapping.member4().octets()
        }
        Some(6) if packet.len() >= 40 => {
            packet[8..24] == mapping.guest6().octets()
                && packet[24..40] == mapping.member6().octets()
        }
        _ => false,
    }
}
struct GuestCapConfig {
    bundle: Option<ConfigValue>,
    endpoint: Option<String>,
    source: Option<String>,
    local_service: Option<String>,
    backend: Option<String>,
    credential_pin: Option<String>,
    credential_source: Option<String>,
}

impl GuestCapConfig {
    fn parse(value: &ConfigValue) -> Result<Self> {
        let object = value.as_object().ok_or_else(bad)?;
        if object.keys().any(|key| {
            !matches!(
                key.as_str(),
                "bundle"
                    | "endpoint"
                    | "source"
                    | "local_service"
                    | "backend"
                    | "credential_pin"
                    | "credential_source"
            )
        }) {
            return Err(bad());
        }
        let text = |key: &str| -> Result<Option<String>> {
            match value.get(key) {
                None => Ok(None),
                Some(value) => value
                    .as_str()
                    .map(|text| Some(text.to_owned()))
                    .ok_or_else(bad),
            }
        };
        Ok(Self {
            bundle: value.get("bundle").cloned(),
            endpoint: text("endpoint")?,
            source: text("source")?,
            local_service: text("local_service")?,
            backend: text("backend")?,
            credential_pin: text("credential_pin")?,
            credential_source: text("credential_source")?,
        })
    }
}

fn cap_source(value: &GuestCapConfig, native: bool) -> Result<Option<SocketAddr>> {
    if !native {
        if value.source.is_some() || value.credential_source.is_some() {
            return Err(bad());
        }
        return Ok(None);
    }
    let source: SocketAddr = value
        .source
        .as_deref()
        .ok_or_else(bad)?
        .parse()
        .map_err(|_| bad())?;
    if source.ip().is_unspecified() || source.port() == 0 {
        return Err(Error::Guest(
            bee_core::GuestError::ExactNativeSourceRequired,
        ));
    }
    Ok(Some(source))
}

pub fn run(path: &Path) -> Result<()> {
    crate::runtime::handle().block_on(run_async(path))
}

pub async fn run_async(path: &Path) -> Result<()> {
    let result = run_inner(path, None).await;
    let flushed = super::super::output::flush().await;
    result.and(flushed)
}

#[cfg(target_os = "linux")]
pub fn run_native(path: &Path, permit_path: &Path) -> Result<()> {
    crate::runtime::handle().block_on(run_native_async(path, permit_path))
}

#[cfg(target_os = "linux")]
pub async fn run_native_async(path: &Path, permit_path: &Path) -> Result<()> {
    let result = run_inner(path, Some(permit_path)).await;
    let flushed = super::super::output::flush().await;
    result.and(flushed)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGuestConfig {
    identity_file: String,
    sequence_file: String,
    network: String,
    roots: Vec<String>,
    initialize: bool,
    business_pid: u64,
    business_inode: u64,
    duration_seconds: u64,
    capabilities: Vec<ConfigValue>,
}

struct GuestConfig {
    identity_file: String,
    sequence_file: String,
    network: String,
    roots: Vec<String>,
    initialize: bool,
    business_pid: u64,
    business_inode: u64,
    duration_seconds: u64,
    capabilities: Vec<Result<GuestCapConfig>>,
}

fn parse_config(bytes: &[u8]) -> Result<GuestConfig> {
    let raw: RawGuestConfig =
        bee_local_config::toml_config::deserialize(bytes).map_err(|_| bad())?;
    if raw.capabilities.is_empty() || raw.capabilities.len() > 4 {
        return Err(bad());
    }
    let capabilities = raw.capabilities.iter().map(GuestCapConfig::parse).collect();
    Ok(GuestConfig {
        identity_file: raw.identity_file,
        sequence_file: raw.sequence_file,
        network: raw.network,
        roots: raw.roots,
        initialize: raw.initialize,
        business_pid: raw.business_pid,
        business_inode: raw.business_inode,
        duration_seconds: raw.duration_seconds,
        capabilities,
    })
}

async fn run_inner(path: &Path, permit_path: Option<&Path>) -> Result<()> {
    let cfg = parse_config(&protected(path, 64 * 1024)?)?;
    let identity = Arc::new(identity::load(Path::new(&cfg.identity_file))?);
    let network = decode::<6>(&cfg.network)?;
    #[cfg(target_os = "linux")]
    let permit = permit_path
        .map(|path| crate::permit::load(path, network, identity.id()))
        .transpose()?;
    #[cfg(not(target_os = "linux"))]
    if permit_path.is_some() {
        return Err(Error::Invalid("NATIVE_LINUX_REQUIRED"));
    }
    if cfg.roots.is_empty() || cfg.roots.len() > 4 {
        return Err(bad());
    }
    let roots = cfg
        .roots
        .iter()
        .map(|value| decode::<32>(value))
        .collect::<Result<Vec<_>>>()?;
    let start = Instant::now();
    let initial = wall()?;
    let sequence = Path::new(&cfg.sequence_file);
    let initialize = cfg.initialize;
    if !sequence.is_absolute() || sequence.try_exists()? == initialize {
        return Err(Error::Guest(bee_core::GuestError::SequenceRequiredOrExists));
    }
    let mut journal = Journal::open(sequence, network, identity.id())?;
    if journal.was_created() != initialize {
        return Err(Error::Guest(
            bee_core::GuestError::SequenceInitializeMismatch,
        ));
    }
    let mut sender = ControlSender::with_sequence_range(journal.reserve(65536)?)?;
    let mut labels = Labels::default();
    let pid = u32::try_from(cfg.business_pid).map_err(|_| bad())?;
    let inode = cfg.business_inode;
    let duration = cfg.duration_seconds;
    if !(1..=900).contains(&duration) {
        return Err(bad());
    }
    let run = GuestRun {
        identity: &identity,
        roots: &roots,
        namespace: (pid, inode),
        start,
    };
    let mut tun = Tun::open_in_owned_namespace(pid, inode, "bee-guest0")?;
    let tun_name = tun.name().to_owned();
    let mut caps = Vec::new();
    let mut waiting = Vec::new();
    let mut indices = BTreeSet::new();
    let mut current = None;
    for value in cfg.capabilities {
        let result: Result<Option<Cap>> = async {
            let value = value?;
            let source = cap_source(&value, permit_path.is_some())?;
            let seed = value.bundle.as_ref().ok_or_else(bad)?;
            let (record, descriptor, index) = bundle::descriptor(seed, network, identity.public())?;
            let id = record.id()?;
            if current.is_some_and(|old| old != id) || !indices.insert(index) {
                return Err(Error::Guest(bee_core::GuestError::GrantOrCapConflict));
            }
            current = Some(id);
            let capability = descriptor.capabilities[index];
            let backend = LocalBackend::read(&value, capability)?;
            let endpoint: SocketAddr = value
                .endpoint
                .as_deref()
                .ok_or_else(bad)?
                .parse()
                .map_err(|_| bad())?;
            if endpoint.port() == 0 || (permit_path.is_none() && !endpoint.ip().is_loopback()) {
                return Err(Error::Service(
                    bee_core::ServiceError::ServiceGuestRealNetworkPermitRequired,
                ));
            }
            let dial = Dial {
                endpoint,
                source,
                peer: capability.member,
                #[cfg(target_os = "linux")]
                permit: permit.clone(),
            };
            if let Some(pin) = value.credential_pin.as_deref() {
                record.verify_signature(network)?;
                let pin = decode::<32>(pin)?;
                if bee_core::identity::node_id(&pin) != capability.member {
                    return Err(Error::Guest(bee_core::GuestError::CredentialPinScope));
                }
                let pull_source = if let Some(data_source) = source {
                    let pull: SocketAddr = value
                        .credential_source
                        .as_deref()
                        .ok_or_else(bad)?
                        .parse()
                        .map_err(|_| bad())?;
                    if pull.ip().is_unspecified() || pull.port() == 0 || pull == data_source {
                        return Err(Error::Guest(
                            bee_core::GuestError::ExactNativeSourceRequired,
                        ));
                    }
                    Some(pull)
                } else {
                    None
                };
                let scope = credentials::Scope {
                    network,
                    guest: identity.public(),
                    pin,
                    grant: id,
                    index: index as u8,
                };
                let floor = credentials::Floor::open(sequence, scope, initialize)?;
                if floor.terminal() {
                    return Err(Error::Guest(bee_core::GuestError::IdRevoked));
                }
                waiting.push(Waiting {
                    managed: Managed {
                        scope,
                        floor,
                        lineage: descriptor.lineage(network, &record.origin),
                        minimum: credential_version(&record),
                        dial: Dial {
                            source: pull_source,
                            ..dial.clone()
                        },
                        known: [0; 32],
                        freshness: Freshness::default(),
                        next: 0,
                        job: None,
                    },
                    backend,
                    dial,
                });
                // Unlike business authorization, a bootstrap lookup can outlive this Grant.
                return Ok(None);
            }
            if value.credential_source.is_some() {
                return Err(bad());
            }
            let mut proof =
                Proof::read(seed, network, roots.clone(), identity.public(), initial, 0)?;
            if let Some(backend) = backend {
                consent(
                    &mut proof,
                    backend.id,
                    &identity,
                    &mut journal,
                    (initial, 0),
                )?;
            }
            let mapping = Mapping::new(&proof.context(initial, 0)?)?;
            if caps.iter().any(|cap: &Cap| collide(cap.mapping, mapping)) {
                return Err(Error::Guest(bee_core::GuestError::MappingCollision));
            }
            let (network, io) = {
                let connecting =
                    dial.clone()
                        .open(mapping, run.namespace, start.elapsed().as_millis() as u64);
                let progress: Result<()> = async {
                    while !connecting.is_finished() {
                        let now = start.elapsed().as_millis() as u64;
                        let wall = wall()?;
                        poll_caps(&mut caps, |cap| {
                            if cap.io.is_some()
                                && cap
                                    .poll(
                                        &mut env(&identity, &mut sender, &mut labels),
                                        &mut tun,
                                        wall,
                                        now,
                                    )
                                    .is_err()
                            {
                                cap.close(
                                    &mut env(&identity, &mut sender, &mut labels),
                                    wall,
                                    now,
                                )?;
                                return Ok(false);
                            }
                            Ok(true)
                        })?;
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    Ok(())
                }
                .await;
                // Await even after a live cap fails: setup cannot leave a namespace job behind.
                let connected = connecting
                    .await
                    .map_err(|_| Error::Guest(bee_core::GuestError::ConnectWorkerFailed))?;
                progress?;
                connected?
            };
            let now = start.elapsed().as_millis() as u64;
            let current_wall = wall()?;
            let ctx = proof.context(current_wall, now)?;
            // These leaf addresses and routes were installed before the connect; the link may only
            // bind that same pair, so reauthorization can never widen what was already set up.
            if Mapping::new(&ctx)? != mapping {
                return Err(Error::Guest(bee_core::GuestError::MappingChanged));
            }
            let mut cap = Cap::staged(proof, ctx, mapping, dial, backend, None);
            if let Err(error) = cap.attach(
                &mut env(&identity, &mut sender, &mut labels),
                (network, io),
                current_wall,
                now,
            ) {
                cap.close(
                    &mut env(&identity, &mut sender, &mut labels),
                    current_wall,
                    now,
                )?;
                return Err(error);
            }
            Ok(Some(cap))
        }
        .await;
        match result {
            Ok(Some(cap)) => caps.push(cap),
            Ok(None) => {}
            Err(error) => emit(NodeEvent::GuestCapError {
                reason: error.to_string(),
            })?,
        }
    }
    emit(NodeEvent::GuestReady {
        guest: hex(&guest_id(network, &identity.public())),
        public: hex(&identity.public()),
        network: hex(&network),
        tun: tun_name,
        ordinary_member_node_created: false,
        business_pid: pid,
        business_inode: inode,
        caps: caps.len(),
        pending_credentials: waiting.len(),
    })?;
    let mut input = commands();
    let mut queued_command = None;
    let mut stop = false;
    let mut next_proxy = 0;
    let mut retiring_jobs = Vec::new();
    let result: Result<()> = async {
        while !stop && start.elapsed() < Duration::from_secs(duration) {
            let now = start.elapsed().as_millis() as u64;
            let wall = wall()?;
            let mut occupied = [None; 4];
            for cap in &caps {
                occupied[cap.proof.index] = Some(cap.mapping);
            }
            let mut at = 0;
            while at < waiting.len() {
                let entry = &mut waiting[at];
                let Some(update) = entry.managed.poll(&identity, start, now).await else {
                    at += 1;
                    continue;
                };
                let index = entry.managed.scope.index;
                if update.reply.status.withdrawn() {
                    let persisted = entry.managed.floor.accept(update.reply, [0; 32]);
                    if entry.managed.floor.terminal() {
                        waiting.swap_remove(at);
                    } else {
                        at += 1;
                    }
                    emit(NodeEvent::GuestCapClosed {
                        index: usize::from(index),
                        reason: persisted
                            .err()
                            .map_or_else(|| "GRANT_REVOKED".to_owned(), |error| error.to_string()),
                    })?;
                    continue;
                }
                let staged = (|| -> Result<_> {
                    let freshness = update_freshness(&update, wall, now)?;
                    let mut proof = entry.managed.proof(&update, &roots, (wall, now))?;
                    if let Some(backend) = entry.backend {
                        consent(&mut proof, backend.id, &identity, &mut journal, (wall, now))?;
                    }
                    let ctx = proof.context(wall, now)?;
                    if ctx.guest_addresses().is_none() {
                        return Err(Error::Guest(bee_core::GuestError::CredentialNoAddresses));
                    }
                    let mapping = Mapping::new(&ctx)?;
                    if occupied
                        .iter()
                        .flatten()
                        .any(|other| collide(*other, mapping))
                    {
                        return Err(Error::Guest(bee_core::GuestError::MappingCollision));
                    }
                    entry.managed.floor.accept(update.reply, ctx.grant_id())?;
                    entry.managed.freshness = freshness;
                    entry.managed.known = update.reply.digest;
                    Ok((proof, ctx, mapping))
                })();
                match staged {
                    Ok((proof, ctx, mapping)) => {
                        let Waiting {
                            dial,
                            managed,
                            backend,
                        } = waiting.swap_remove(at);
                        occupied[proof.index] = Some(mapping);
                        caps.push(Cap::staged(
                            proof,
                            ctx,
                            mapping,
                            dial,
                            backend,
                            Some(managed),
                        ));
                    }
                    Err(error) => {
                        emit(NodeEvent::GuestCredentialRejected {
                            index: usize::from(index),
                            reason: error.to_string(),
                        })?;
                        at += 1;
                    }
                }
            }
            for cap in &mut caps {
                if let Err(error) = cap
                    .managed_tick(
                        &run,
                        &mut env(&identity, &mut sender, &mut labels),
                        &mut journal,
                        (wall, now),
                        &occupied,
                    )
                    .await
                {
                    let fresh = cap
                        .managed
                        .as_ref()
                        .is_some_and(|managed| managed.freshness.active(wall, now));
                    if !fresh || !cap.ready {
                        cap.close(&mut env(&identity, &mut sender, &mut labels), wall, now)?;
                    }
                    emit(NodeEvent::GuestCredentialRejected {
                        index: cap.proof.index,
                        reason: error.to_string(),
                    })?;
                }
                occupied[cap.proof.index] = Some(cap.mapping);
            }
            poll_caps(&mut caps, |cap| {
                if cap
                    .managed
                    .as_ref()
                    .is_some_and(|managed| managed.floor.terminal())
                {
                    if let Some((_, job)) = cap.connecting.take() {
                        retiring_jobs.push(job);
                    }
                    emit(NodeEvent::GuestCapClosed {
                        index: cap.proof.index,
                        reason: "GUEST_ID_REVOKED".to_owned(),
                    })?;
                    return Ok(false);
                }
                if cap.io.is_none() && cap.managed.is_some() {
                    return Ok(true);
                }
                match cap.poll(
                    &mut env(&identity, &mut sender, &mut labels),
                    &mut tun,
                    wall,
                    now,
                ) {
                    Ok(()) => Ok(true),
                    Err(error) => {
                        cap.close(&mut env(&identity, &mut sender, &mut labels), wall, now)?;
                        emit(NodeEvent::GuestCapClosed {
                            index: cap.proof.index,
                            reason: error.to_string(),
                        })?;
                        Ok(cap.managed.is_some())
                    }
                }
            })?;
            for _ in 0..32 {
                let Some(packet) = tun.read_packet()? else {
                    break;
                };
                if let Some(cap) = caps
                    .iter_mut()
                    .find(|cap| cap.ready && selected(cap.mapping, &packet))
                {
                    if cap
                        .io
                        .as_ref()
                        .is_some_and(|io| io.queued_frames() >= crate::stream::GUEST_DATA_QUEUE)
                    {
                        cap.backpressure_drops = cap.backpressure_drops.saturating_add(1);
                        continue;
                    }
                    let result = cap.retriable(now, |cap| {
                        cap.refresh(&mut env(&identity, &mut sender, &mut labels), wall, now)?;
                        cap.link
                            .as_mut()
                            .expect("ready carrier has a link")
                            .send_ip(
                                &mut env(&identity, &mut sender, &mut labels),
                                &cap.ctx,
                                &packet,
                                wall,
                                now,
                            )?;
                        cap.drain(&mut env(&identity, &mut sender, &mut labels), wall, now)
                    });
                    if let Err(error) = result {
                        emit(NodeEvent::GuestPacketRejected {
                            index: cap.proof.index,
                            reason: error.to_string(),
                        })?;
                        cap.close(&mut env(&identity, &mut sender, &mut labels), wall, now)?;
                    }
                }
            }
            if now >= next_proxy {
                for cap in &mut caps {
                    if cap.proxies(pid, inode).is_err() {
                        cap.close(&mut env(&identity, &mut sender, &mut labels), wall, now)?;
                    }
                }
                next_proxy = now.saturating_add(100);
            }
            for _ in 0..16 {
                let bytes = match queued_command
                    .take()
                    .map(Ok)
                    .unwrap_or_else(|| input.try_recv())
                {
                    Ok(Some(bytes)) => bytes,
                    Ok(None) => {
                        stop = true;
                        break;
                    }
                    Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
                    Err(_) => {
                        stop = true;
                        break;
                    }
                };
                let command = (|| -> Result<NodeEvent> {
                    match GuestCommand::parse(&bytes)? {
                        GuestCommand::Status => Ok(NodeEvent::GuestStatus {
                            pending_credentials: waiting
                                .iter()
                                .map(|cap| cap.managed.scope.index)
                                .collect(),
                            caps: caps.iter().map(GuestCapStatus::capture).collect(),
                        }),
                        GuestCommand::StopCap { index } => {
                            if let Some(at) = waiting
                                .iter()
                                .position(|cap| usize::from(cap.managed.scope.index) == index)
                            {
                                waiting.swap_remove(at);
                                return Ok(NodeEvent::GuestCapStopped { index });
                            }
                            let at = caps
                                .iter()
                                .position(|cap| cap.proof.index == index)
                                .ok_or_else(bad)?;
                            let mut cap = caps.remove(at);
                            if let Some((_, job)) = cap.connecting.take() {
                                retiring_jobs.push(job);
                            }
                            cap.close(&mut env(&identity, &mut sender, &mut labels), wall, now)?;
                            Ok(NodeEvent::GuestCapStopped { index })
                        }
                        GuestCommand::Stop => {
                            stop = true;
                            Ok(NodeEvent::Stopping)
                        }
                    }
                })();
                match command {
                    Ok(response) => emit(response)?,
                    Err(error) => emit(NodeEvent::CommandError {
                        reason: error.to_string(),
                    })?,
                }
            }
            if stop {
                break;
            }
            queued_command = wait(&mut input, true, Duration::from_millis(20), |cx| {
                let mut readiness = crate::runtime::Readiness::default();
                readiness.add(tun.poll_ready(cx));
                for cap in &mut caps {
                    if let Some(io) = &mut cap.io {
                        readiness.add(io.poll_ready(cx));
                    }
                }
                readiness.finish()
            })
            .await?;
        }
        Ok(())
    }
    .await;
    waiting.clear();
    let now = start.elapsed().as_millis() as u64;
    let mut cleanup_error = None;
    for cap in &mut caps {
        if let Some((_, job)) = cap.connecting.take() {
            retiring_jobs.push(job);
        }
        if let Err(error) = cap.close(
            &mut env(&identity, &mut sender, &mut labels),
            wall().unwrap_or(initial),
            now,
        ) {
            eprintln!("GUEST_SOCKET_CLEANUP_FAILED:{error}");
            cleanup_error.get_or_insert(error);
        }
    }
    // A started blocking setup may already have installed routes; its returned Network owns
    // withdrawal. Join before dropping the TUN instead of detaching that cleanup.
    for job in retiring_jobs {
        drop(job.await);
    }
    result?;
    if let Some(error) = cleanup_error {
        return Err(error);
    }
    emit(NodeEvent::GuestStopped {
        ordinary_member_node_created: false,
    })
}

#[cfg(test)]
mod cleanup_tests {
    use super::*;

    #[test]
    fn guest_config_is_strict_toml_but_bundle_keeps_its_shape() {
        let bytes = br#"
identity_file = "/identity"
sequence_file = "/sequence"
network = "abc"
roots = ["0101010101010101010101010101010101010101010101010101010101010101"]
initialize = true
business_pid = 1
business_inode = 1
duration_seconds = 1
capabilities = [{ endpoint = "127.0.0.1:1", bundle = { format = "bee-guest-bundle-v1", tickets = ["one"] } }]
"#;
        let config = parse_config(bytes).unwrap();
        let value = config.capabilities[0].as_ref().unwrap();
        let seed = value.bundle.as_ref().unwrap();
        assert_eq!(seed["format"], "bee-guest-bundle-v1");
        assert_eq!(seed["tickets"][0], "one");
        for bytes in [
            &br#"{"network":"abc"}"#[..],
            &b"network = 'abc'\nnetwork = 'def'\n"[..],
            &b"network = nan\n"[..],
            &b"unknown = 1\n"[..],
            &[0xff][..],
        ] {
            assert!(parse_config(bytes).is_err());
        }
    }

    #[test]
    fn source_is_explicit_and_exclusive_to_native_scope() {
        let config = ConfigValue::Table(BTreeMap::from([
            (
                "endpoint".to_owned(),
                ConfigValue::String("192.0.2.2:49001".to_owned()),
            ),
            ("bundle".to_owned(), ConfigValue::Table(BTreeMap::new())),
        ]));
        let mut value = GuestCapConfig::parse(&config).unwrap();
        assert_eq!(cap_source(&value, false).unwrap(), None);
        assert!(cap_source(&value, true).is_err());
        value.source = Some("192.0.2.1:49002".into());
        assert!(cap_source(&value, false).is_err());
        assert_eq!(
            cap_source(&value, true).unwrap(),
            Some("192.0.2.1:49002".parse().unwrap())
        );
        for source in ["192.0.2.1:0", "0.0.0.0:49002", "[::]:49002", "192.0.2.1"] {
            value.source = Some(source.into());
            assert!(cap_source(&value, true).is_err(), "accepted {source}");
        }
    }
    #[test]
    fn only_a_stale_snapshot_asks_for_a_remint() {
        assert!(Link::needs_reauth(&Error::Guest(
            bee_core::GuestError::ContextStale
        )));
        assert!(Link::needs_reauth(&Error::Guest(
            bee_core::GuestError::ContextManagementStale
        )));
        // Every real refusal keeps retiring the carrier: no retry can restore lost authority.
        for reason in [
            "GUEST_CONTEXT_EXPIRED",
            "GUEST_CHANNEL_BINDING_MISMATCH",
            "GUEST_MAPPING_CHANGED",
            "GUEST_LEAF_CAP",
            "GUEST_NATIVE_CONTEXT_MISMATCH",
            "GUEST_CAP_CLOSED",
        ] {
            assert!(
                !Link::needs_reauth(&Error::Invalid(reason)),
                "retried {reason}"
            );
        }
    }
    #[test]
    fn first_close_error_leaves_every_cap_for_explicit_final_cleanup() {
        let mut caps = vec![0, 1, 2];
        let mut closed = Vec::new();
        let result = poll_caps(&mut caps, |cap| {
            closed.push(*cap);
            Err(Error::Invalid("SIMULATED_SOCKET_ABORT_FAILURE"))
        });
        assert!(result.is_err());
        assert_eq!(closed, vec![0]);
        for cap in caps {
            closed.push(cap);
        }
        assert!(closed.contains(&0) && closed.contains(&1) && closed.contains(&2));
        let guest_stopped = result.is_ok();
        assert!(!guest_stopped);
    }
}

#[cfg(test)]
#[test]
fn guest_credential_lease_cannot_survive_lost_contact_or_a_backwards_wall_clock() {
    use bee_core::service::guest_control::refresh::Reply;
    let update = credentials::Update {
        reply: Reply {
            status: Status::Unchanged,
            issued: 120,
            expires: 150,
            version: [1, 7],
            digest: [1; 32],
            len: 0,
        },
        bundle: Vec::new(),
        requested_at: 1_000,
    };
    let freshness = update_freshness(&update, 120, 2_000).unwrap();
    assert!(freshness.active(149, 30_999));
    assert!(!freshness.active(100, 31_000));
    assert!(!freshness.active(150, 3_000));
}
