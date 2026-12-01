//! A separate same-binary Guest role: private per-cap crypto, never an ordinary Member Node.
use super::super::{
    runtime::{commands, decode, emit, hex, keys, number, protected, text, wait, wall},
    tcp,
};
use super::{bundle::Proof, mapping, network::Network};
use crate::{identity, journal::Journal, stream::Framed, tcp::Carrier, tun::Tun};
use bee_core::{
    Error, Result,
    control::{ControlSender, Payload},
    identity::Identity,
    label::Labels,
    service::{
        Claims, Kind, Record,
        channel::VerifiedGuestContext,
        grant::{Consent, guest_id},
        guest_control,
        leaf::{Endpoint, Mapping},
        link::{Env, Link},
    },
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr, TcpStream},
    path::Path,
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
/// A stale snapshot is recoverable only while a remint still lands soon: past this window the
/// authority itself is unreachable and the cap reports its original error instead of spinning.
const REAUTHORIZE_GRACE_MS: u64 = 2_000;
struct Cap {
    proof: Proof,
    link: Link,
    io: Option<Carrier>,
    #[cfg(target_os = "linux")]
    permit: Option<crate::permit::HostPermit>,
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
    fn close(&mut self, env: &mut Env<'_>, wall: u64, now: u64) -> Result<()> {
        for proxy in self.proxies.values() {
            proxy.cancel();
        }
        self.proxies.clear();
        let _ = self.link.close(env, &self.ctx, wall, now);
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
        let io = self.io.as_mut().ok_or(Error::Invalid("GUEST_CAP_CLOSED"))?;
        #[cfg(target_os = "linux")]
        if let Some(permit) = &self.permit {
            let Carrier::Native { frames, .. } = io else {
                return Err(Error::Invalid("GUEST_NATIVE_CONTEXT_MISMATCH"));
            };
            if !permit.shares_state(frames.permit()) {
                return Err(Error::Invalid("GUEST_NATIVE_CONTEXT_MISMATCH"));
            }
            frames.check_live()?;
        }
        let _ = io;
        Ok(())
    }
    fn drain(&mut self, env: &mut Env<'_>, wall: u64, now: u64) -> Result<()> {
        self.check_carrier()?;
        for frame in self.link.drain_outgoing(env, &self.ctx, wall, now)? {
            let io = self.io.as_mut().ok_or(Error::Invalid("GUEST_CAP_CLOSED"))?;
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
            return Err(Error::Invalid("GUEST_MAPPING_CHANGED"));
        }
        self.ctx = ctx;
        Ok(())
    }
    fn refresh(&mut self, env: &mut Env<'_>, wall: u64, now: u64) -> Result<()> {
        self.check_carrier()?;
        self.reauthorize(wall, now)?;
        self.link.tick(env, &self.ctx, wall, now)?;
        self.ready = self.link.ready(env, &self.ctx, wall, now)?;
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
        while let Some(packet) = self.link.peek_received(env, &self.ctx, wall, now)? {
            match write(packet) {
                Ok(()) => {
                    self.link.take_received(env, &self.ctx, wall, now)?;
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
            return Err(Error::Invalid("GUEST_HANDSHAKE_DEADLINE"));
        }
        self.drain(env, wall, now)?;
        if !self.deliver(env, wall, now, |packet| tun.write_packet(packet))? {
            return Ok(());
        }
        for frame in self
            .io
            .as_mut()
            .ok_or(Error::Invalid("GUEST_CAP_CLOSED"))?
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
                    self.link
                        .apply_retry(env, &self.ctx, retry.cookie, wall, now)?;
                }
                bee_wire::FrameKind::Control => {
                    let io = self.io.as_ref().expect("carrier checked");
                    self.link.handle_control_if(
                        env,
                        &self.ctx,
                        &frame,
                        wall,
                        now,
                        || Ok(()),
                        || io.charge_control(),
                    )?;
                }
                bee_wire::FrameKind::Data => {
                    self.link.handle_data(env, &self.ctx, &frame, wall, now)?
                }
                _ => return Err(Error::Invalid("GUEST_FRAME_NOT_ALLOWED")),
            }
        }
        self.ready = self.link.ready(env, &self.ctx, wall, now)?;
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
pub fn create_key(network: &str, file: &Path) -> Result<()> {
    let network = decode::<32>(network)?;
    if !file.is_absolute() {
        return Err(bad());
    }
    let identity = identity::create(file)?;
    // This one-shot CLI has no packet loop; finish stdout before the process exits.
    use std::io::Write as _;
    let mut stdout = std::io::stdout().lock();
    writeln!(
        stdout,
        "{}",
        json!({"event":"guest_key","public":hex(&identity.public()),"guest":hex(&guest_id(network,&identity.public())),"authority_private_exported":false})
    )?;
    stdout.flush()?;
    Ok(())
}
fn cap_source(value: &Value, native: bool) -> Result<Option<SocketAddr>> {
    if !native {
        keys(value, &["bundle", "endpoint", "local_service", "backend"])?;
        return Ok(None);
    }
    keys(
        value,
        &["bundle", "endpoint", "source", "local_service", "backend"],
    )?;
    let source: SocketAddr = text(value, "source")?.parse().map_err(|_| bad())?;
    if source.ip().is_unspecified() || source.port() == 0 {
        return Err(Error::Invalid("GUEST_EXACT_NATIVE_SOURCE_REQUIRED"));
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

fn parse_config(bytes: &[u8]) -> Result<Value> {
    let cfg = crate::toml_config::value_tree(bytes).map_err(|_| bad())?;
    keys(
        &cfg,
        &[
            "identity_file",
            "sequence_file",
            "network",
            "roots",
            "initialize",
            "business_pid",
            "business_inode",
            "duration_seconds",
            "capabilities",
        ],
    )?;
    Ok(cfg)
}

async fn run_inner(path: &Path, permit_path: Option<&Path>) -> Result<()> {
    let cfg = parse_config(&protected(path, 64 * 1024)?)?;
    let identity = identity::load(Path::new(text(&cfg, "identity_file")?))?;
    let network = decode::<32>(text(&cfg, "network")?)?;
    #[cfg(target_os = "linux")]
    let permit = permit_path
        .map(|path| crate::permit::load(path, network, identity.id()))
        .transpose()?;
    #[cfg(not(target_os = "linux"))]
    if permit_path.is_some() {
        return Err(Error::Invalid("NATIVE_LINUX_REQUIRED"));
    }
    let roots = cfg
        .get("roots")
        .and_then(Value::as_array)
        .filter(|v| !v.is_empty() && v.len() <= 4)
        .ok_or_else(bad)?
        .iter()
        .map(|v| decode::<32>(v.as_str().ok_or_else(bad)?))
        .collect::<Result<Vec<_>>>()?;
    let start = Instant::now();
    let initial = wall()?;
    let sequence = Path::new(text(&cfg, "sequence_file")?);
    let initialize = cfg
        .get("initialize")
        .and_then(Value::as_bool)
        .ok_or_else(bad)?;
    if !sequence.is_absolute() || sequence.try_exists()? == initialize {
        return Err(Error::Invalid("GUEST_SEQUENCE_REQUIRED_OR_EXISTS"));
    }
    let mut journal = Journal::open(sequence, network, identity.id())?;
    if journal.was_created() != initialize {
        return Err(Error::Invalid("GUEST_SEQUENCE_INITIALIZE_MISMATCH"));
    }
    let mut sender = ControlSender::with_sequence_range(journal.reserve(65536)?)?;
    let mut labels = Labels::default();
    let pid = u32::try_from(number(&cfg, "business_pid")?).map_err(|_| bad())?;
    let inode = number(&cfg, "business_inode")?;
    let duration = number(&cfg, "duration_seconds")?;
    if !(1..=900).contains(&duration) {
        return Err(bad());
    }
    let mut tun = Tun::open_in_owned_namespace(pid, inode, "bee-guest0")?;
    let values = cfg
        .get("capabilities")
        .and_then(Value::as_array)
        .filter(|v| !v.is_empty() && v.len() <= 4)
        .ok_or_else(bad)?;
    let mut caps = Vec::new();
    let mut indices = BTreeSet::new();
    let mut current = None;
    for value in values {
        let result: Result<Cap> = async {
            let source = cap_source(value, permit_path.is_some())?;
            let mut proof = Proof::read(
                value.get("bundle").ok_or_else(bad)?,
                network,
                roots.clone(),
                identity.public(),
                initial,
                0,
            )?;
            let id = proof.grant.id()?;
            if current.is_some_and(|old| old != id) || !indices.insert(proof.index) {
                return Err(Error::Invalid("GUEST_GRANT_OR_CAP_CONFLICT"));
            }
            current = Some(id);
            let capability = proof.descriptor.capabilities[proof.index];
            let backend = if capability.direction == 3 {
                let local = decode::<16>(text(value, "local_service")?)?;
                let backend: SocketAddr = text(value, "backend")?.parse().map_err(|_| bad())?;
                if !backend.ip().is_loopback()
                    || backend.port() != capability.port
                    || backend.port() == 0
                {
                    return Err(Error::Invalid("GUEST_EXPLICIT_LOCAL_MAPPING_REQUIRED"));
                }
                let sequence = journal.reserve(1)?.start;
                let consent = Consent {
                    grant: id,
                    local_service: local,
                    member: capability.member,
                    port: capability.port,
                    revision: sequence,
                    mapping_nonce: bee_core::random()?,
                };
                let record = Record::signed(
                    &identity,
                    Claims {
                        kind: Kind::GuestConsent,
                        network,
                        issuer_revision: 0,
                        sequence,
                        issued: initial,
                        not_before: initial,
                        expires: proof.grant.claims.expires,
                    },
                    consent.encode_body()?,
                )?;
                proof.admit_consent(record, local, initial, 0)?;
                Some(backend)
            } else {
                if value.get("local_service").is_some() || value.get("backend").is_some() {
                    return Err(bad());
                }
                None
            };
            let ctx = proof.context(initial, 0)?;
            let mapping = Mapping::new(&ctx)?;
            if caps.iter().any(|cap: &Cap| collide(cap.mapping, mapping)) {
                return Err(Error::Invalid("GUEST_MAPPING_COLLISION"));
            }
            let endpoint: SocketAddr = text(value, "endpoint")?.parse().map_err(|_| bad())?;
            if endpoint.port() == 0 || (permit_path.is_none() && !endpoint.ip().is_loopback()) {
                return Err(Error::Invalid("SERVICE_GUEST_REAL_NETWORK_PERMIT_REQUIRED"));
            }
            #[cfg(target_os = "linux")]
            let connecting_permit = permit.clone();
            let peer = ctx.member_id();
            let connect_now = start.elapsed().as_millis() as u64;
            // Bounded setup runs off-thread so live caps keep their original deadlines.
            let connecting =
                crate::runtime::handle().spawn_blocking(move || -> Result<(Network, Carrier)> {
                    let network = Network::open(pid, inode, mapping, Endpoint::Guest)?;
                    #[cfg(target_os = "linux")]
                    if let Some(permit) = connecting_permit {
                        let mut frames = crate::stream::native_client(
                            &permit,
                            source.ok_or_else(bad)?,
                            peer,
                            endpoint,
                            connect_now,
                        )?;
                        frames = frames.into_guest();
                        let local = frames.local_addr()?;
                        let remote = frames.peer_addr()?;
                        return Ok((
                            network,
                            Carrier::Native {
                                frames,
                                local,
                                remote,
                            },
                        ));
                    }
                    let _ = (source, peer);
                    let socket = TcpStream::connect_timeout(&endpoint, Duration::from_secs(2))?;
                    Ok((network, Carrier::Lab(Framed::guest(socket, connect_now)?)))
                });
            let progress: Result<()> = async {
                while !connecting.is_finished() {
                    let now = start.elapsed().as_millis() as u64;
                    let wall = wall()?;
                    poll_caps(&mut caps, |cap| {
                        if cap
                            .poll(
                                &mut env(&identity, &mut sender, &mut labels),
                                &mut tun,
                                wall,
                                now,
                            )
                            .is_err()
                        {
                            cap.close(&mut env(&identity, &mut sender, &mut labels), wall, now)?;
                            return Ok(false);
                        }
                        Ok(true)
                    })?;
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                Ok(())
            }
            .await;
            // Await even after a live cap fails, so setup cannot leave a namespace job behind.
            let connected = connecting
                .await
                .map_err(|_| Error::Invalid("GUEST_CONNECT_WORKER_FAILED"))?;
            progress?;
            let (network, io) = connected?;
            let now = start.elapsed().as_millis() as u64;
            let current_wall = wall()?;
            let ctx = proof.context(current_wall, now)?;
            // These leaf addresses and routes were installed before the connect; the link may only
            // bind that same pair, so reauthorization can never widen what was already set up.
            if Mapping::new(&ctx)? != mapping {
                return Err(Error::Invalid("GUEST_MAPPING_CHANGED"));
            }
            let link = Link::initiate(
                &mut env(&identity, &mut sender, &mut labels),
                &ctx,
                proof.admission()?,
                current_wall,
                now,
            )?;
            let mut cap = Cap {
                proof,
                link,
                io: Some(io),
                #[cfg(target_os = "linux")]
                permit: permit.clone(),
                ctx,
                mapping,
                handshake: [0; 16],
                retry: 0,
                reauth_since: None,
                ready: false,
                started: now,
                backend,
                proxies: BTreeMap::new(),
                network: Some(network),
                backpressure_drops: 0,
            };
            let initialized = (|| -> Result<()> {
                let frames = cap.link.drain_outgoing(
                    &mut env(&identity, &mut sender, &mut labels),
                    &cap.ctx,
                    current_wall,
                    now,
                )?;
                let first = frames.first().ok_or_else(bad)?;
                let parsed =
                    bee_wire::envelope::SignedFrame::decode(first, guest_control::FRAME_MAX)?;
                let (signal, _) = bee_wire::guest::decode_signal_with_limit(
                    parsed.payload,
                    guest_control::FRAME_MAX,
                )?;
                let Payload::Signal { id: handshake, .. } = signal else {
                    return Err(bad());
                };
                cap.handshake = handshake;
                for frame in frames {
                    let io = cap.io.as_mut().ok_or(Error::Invalid("GUEST_CAP_CLOSED"))?;
                    io.charge_control()?;
                    io.enqueue(&frame)?;
                }
                Ok(())
            })();
            if let Err(error) = initialized {
                cap.close(
                    &mut env(&identity, &mut sender, &mut labels),
                    current_wall,
                    now,
                )?;
                return Err(error);
            }
            Ok(cap)
        }
        .await;
        match result {
            Ok(cap) => caps.push(cap),
            Err(error) => emit(json!({"event":"guest_cap_error","reason":error.to_string()}))?,
        }
    }
    emit(
        json!({"event":"guest_ready","guest":hex(&guest_id(network,&identity.public())),"public":hex(&identity.public()),"network":hex(&network),"tun":"bee-guest0","ordinary_member_node_created":false,"business_pid":pid,"business_inode":inode,"caps":caps.len()}),
    )?;
    let mut input = commands();
    let mut queued_command = None;
    let mut stop = false;
    let mut next_proxy = 0;
    let result: Result<()> = async {
        while !stop && start.elapsed() < Duration::from_secs(duration) {
            let now = start.elapsed().as_millis() as u64;
            let wall = wall()?;
            poll_caps(&mut caps, |cap| {
                match cap.poll(
                    &mut env(&identity, &mut sender, &mut labels),
                    &mut tun,
                    wall,
                    now,
                ) {
                    Ok(()) => Ok(true),
                    Err(error) => {
                        cap.close(&mut env(&identity, &mut sender, &mut labels), wall, now)?;
                        emit(
                            json!({"event":"guest_cap_closed","index":cap.proof.index,"reason":error.to_string()}),
                        )?;
                        Ok(false)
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
                        cap.link.send_ip(
                            &mut env(&identity, &mut sender, &mut labels),
                            &cap.ctx,
                            &packet,
                            wall,
                            now,
                        )?;
                        cap.drain(&mut env(&identity, &mut sender, &mut labels), wall, now)
                    });
                    if let Err(error) = result {
                        emit(
                            json!({"event":"guest_packet_rejected","index":cap.proof.index,"reason":error.to_string()}),
                        )?;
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
                let bytes = match queued_command.take().map(Ok).unwrap_or_else(|| input.try_recv()) {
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
                let command = (|| -> Result<Value> {
                    let value: Value = serde_json::from_slice(&bytes).map_err(|_| bad())?;
                    match text(&value, "op")? {
                        "status" => {
                            keys(&value, &["op"])?;
                            Ok(
                                json!({"event":"guest_status","ordinary_member_node_created":false,"caps":caps.iter().map(|cap|json!({"index":cap.proof.index,"grant":hex(&cap.ctx.grant_id()),"ready":cap.ready,"direction":cap.ctx.capability().direction,"port":cap.mapping.target_port(),"guest4":cap.mapping.guest4(),"member4":cap.mapping.member4(),"guest6":cap.mapping.guest6(),"member6":cap.mapping.member6(),"proxies":cap.proxies.len(),"healthy_backends":cap.proxies.values().map(|p|p.stats().healthy_backends).sum::<usize>(),"backpressure_drops":cap.backpressure_drops,"consent":cap.ctx.consent_id().map(|id|hex(&id))})).collect::<Vec<_>>()}),
                            )
                        }
                        "stop_cap" => {
                            keys(&value, &["op", "index"])?;
                            let index =
                                usize::try_from(number(&value, "index")?).map_err(|_| bad())?;
                            let at = caps
                                .iter()
                                .position(|cap| cap.proof.index == index)
                                .ok_or_else(bad)?;
                            let mut cap = caps.remove(at);
                            cap.close(&mut env(&identity, &mut sender, &mut labels), wall, now)?;
                            Ok(json!({"event":"guest_cap_stopped","index":index}))
                        }
                        "stop" => {
                            keys(&value, &["op"])?;
                            stop = true;
                            Ok(json!({"event":"stopping"}))
                        }
                        _ => Err(Error::Invalid("GUEST_COMMAND_NOT_ALLOWED")),
                    }
                })();
                match command {
                    Ok(value) => emit(value)?,
                    Err(error) => {
                        emit(json!({"event":"command_error","reason":error.to_string()}))?
                    }
                }
            }
            if stop { break; }
            queued_command = wait(&mut input, true, Duration::from_millis(20), |cx| {
                let mut readiness = crate::runtime::Readiness::default();
                readiness.add(tun.poll_ready(cx));
                for cap in &mut caps {
                    if let Some(io) = &mut cap.io { readiness.add(io.poll_ready(cx)); }
                }
                readiness.finish()
            }).await?;
        }
        Ok(())
    }.await;
    let now = start.elapsed().as_millis() as u64;
    let mut cleanup_error = None;
    for cap in &mut caps {
        if let Err(error) = cap.close(
            &mut env(&identity, &mut sender, &mut labels),
            wall().unwrap_or(initial),
            now,
        ) {
            eprintln!("GUEST_SOCKET_CLEANUP_FAILED:{error}");
            cleanup_error.get_or_insert(error);
        }
    }
    result?;
    if let Some(error) = cleanup_error {
        return Err(error);
    }
    emit(json!({"event":"guest_stopped","ordinary_member_node_created":false}))
}

#[cfg(test)]
mod cleanup_tests {
    use super::*;

    #[test]
    fn guest_config_is_strict_toml_but_bundle_keeps_its_shape() {
        let bytes = br#"
network = "abc"
capabilities = [{ endpoint = "127.0.0.1:1", bundle = { format = "bee-guest-bundle-v1", tickets = ["one"] } }]
"#;
        let config = parse_config(bytes).unwrap();
        assert_eq!(
            config["capabilities"][0]["bundle"]["format"],
            "bee-guest-bundle-v1"
        );
        assert_eq!(config["capabilities"][0]["bundle"]["tickets"][0], "one");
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
        let mut value = json!({"bundle":{}, "endpoint":"192.0.2.2:49001"});
        assert_eq!(cap_source(&value, false).unwrap(), None);
        assert!(cap_source(&value, true).is_err());
        value["source"] = json!("192.0.2.1:49002");
        assert!(cap_source(&value, false).is_err());
        assert_eq!(
            cap_source(&value, true).unwrap(),
            Some("192.0.2.1:49002".parse().unwrap())
        );
        for source in ["192.0.2.1:0", "0.0.0.0:49002", "[::]:49002", "192.0.2.1"] {
            value["source"] = json!(source);
            assert!(cap_source(&value, true).is_err(), "accepted {source}");
        }
    }
    #[test]
    fn only_a_stale_snapshot_asks_for_a_remint() {
        assert!(Link::needs_reauth(&Error::Invalid("GUEST_CONTEXT_STALE")));
        assert!(Link::needs_reauth(&Error::Invalid(
            "GUEST_CONTEXT_MANAGEMENT_STALE"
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
