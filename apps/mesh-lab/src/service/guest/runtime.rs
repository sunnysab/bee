//! A separate same-binary Guest role: private per-cap crypto, never an ordinary Member Node.
use super::super::{
    runtime::{commands, decode, emit, hex, keys, number, protected, text, wall},
    tcp,
};
use super::{bundle::Proof, mapping, network::Network};
use crate::{identity, journal::Journal, stream::Framed, tun::Tun};
use mesh_core::{
    Error, Result,
    control::{ControlSender, Payload},
    identity::Identity,
    label::Labels,
    service::{
        Claims, Kind, Record,
        channel::VerifiedGuestContext,
        grant::{Consent, guest_id},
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
struct Cap {
    proof: Proof,
    link: Link,
    io: Framed<TcpStream>,
    ctx: VerifiedGuestContext,
    mapping: Mapping,
    handshake: [u8; 16],
    retry: u8,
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
    fn drain(&mut self, env: &mut Env<'_>, wall: u64, now: u64) -> Result<()> {
        for frame in self.link.drain_outgoing(env, &self.ctx, wall, now)? {
            self.io.enqueue(&frame)?;
        }
        Ok(())
    }
    fn refresh(&mut self, env: &mut Env<'_>, wall: u64, now: u64) -> Result<()> {
        self.ctx = self.proof.context(wall, now)?;
        self.link.tick(env, &self.ctx, wall, now)?;
        self.ready = self.link.ready(env, &self.ctx, wall, now)?;
        Ok(())
    }
    fn deliver(
        &mut self,
        env: &mut Env<'_>,
        wall: u64,
        now: u64,
        mut write: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<bool> {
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
        self.refresh(env, wall, now)?;
        if !self.ready && now.saturating_sub(self.started) >= 10000 {
            return Err(Error::Invalid("GUEST_HANDSHAKE_DEADLINE"));
        }
        self.drain(env, wall, now)?;
        if !self.deliver(env, wall, now, |packet| tun.write_packet(packet))? {
            return Ok(());
        }
        for frame in self.io.poll(now)? {
            match mesh_wire::classify(&frame) {
                mesh_wire::FrameKind::Cookie => {
                    let retry = mesh_wire::cookie::Retry::decode(&frame)?;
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
                mesh_wire::FrameKind::Control => self
                    .link
                    .handle_control(env, &self.ctx, &frame, wall, now)?,
                mesh_wire::FrameKind::Data => {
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
    emit(
        json!({"event":"guest_key","public":hex(&identity.public()),"guest":hex(&guest_id(network,&identity.public())),"authority_private_exported":false}),
    )
}
pub fn run(path: &Path) -> Result<()> {
    let cfg: Value = serde_json::from_slice(&protected(path, 64 * 1024)?).map_err(|_| bad())?;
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
    let identity = identity::load(Path::new(text(&cfg, "identity_file")?))?;
    let network = decode::<32>(text(&cfg, "network")?)?;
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
    let mut tun = Tun::open_in_owned_namespace(pid, inode, "m6guest0")?;
    let values = cfg
        .get("capabilities")
        .and_then(Value::as_array)
        .filter(|v| !v.is_empty() && v.len() <= 4)
        .ok_or_else(bad)?;
    let mut caps = Vec::new();
    let mut indices = BTreeSet::new();
    let mut current = None;
    for value in values {
        let result = (|| -> Result<Cap> {
            keys(value, &["bundle", "endpoint", "local_service", "backend"])?;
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
                    || matches!(backend.port(), 0 | 47818)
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
                    mapping_nonce: mesh_core::random()?,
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
            if !endpoint.ip().is_loopback() || matches!(endpoint.port(), 0 | 47818) {
                return Err(Error::Invalid("M6_GUEST_REAL_NETWORK_PERMIT_REQUIRED"));
            }
            let network = Network::open(pid, inode, mapping, Endpoint::Guest)?;
            let socket = TcpStream::connect_timeout(&endpoint, Duration::from_secs(2))?;
            let now = start.elapsed().as_millis() as u64;
            let current_wall = wall()?;
            let ctx = proof.context(current_wall, now)?;
            let mut io = Framed::guest(socket, now)?;
            let mut link = Link::initiate(
                &mut env(&identity, &mut sender, &mut labels),
                &ctx,
                proof.admission()?,
                current_wall,
                now,
            )?;
            let frames = link.drain_outgoing(
                &mut env(&identity, &mut sender, &mut labels),
                &ctx,
                current_wall,
                now,
            )?;
            let first = frames.first().ok_or_else(bad)?;
            let parsed = mesh_wire::envelope::SignedFrame::decode(first, 1472)?;
            let (signal, _) = mesh_wire::guest::decode_signal(parsed.payload)?;
            let Payload::Signal { id: handshake, .. } = signal else {
                return Err(bad());
            };
            for frame in frames {
                io.enqueue(&frame)?;
            }
            Ok(Cap {
                proof,
                link,
                io,
                ctx,
                mapping,
                handshake,
                retry: 0,
                ready: false,
                started: now,
                backend,
                proxies: BTreeMap::new(),
                network: Some(network),
                backpressure_drops: 0,
            })
        })();
        match result {
            Ok(cap) => caps.push(cap),
            Err(error) => emit(json!({"event":"guest_cap_error","reason":error.to_string()}))?,
        }
    }
    emit(
        json!({"event":"guest_ready","guest":hex(&guest_id(network,&identity.public())),"public":hex(&identity.public()),"network":hex(&network),"tun":"m6guest0","ordinary_member_node_created":false,"business_pid":pid,"business_inode":inode,"caps":caps.len(),"public_deployment_allowed":false}),
    )?;
    let input = commands();
    let mut stop = false;
    let mut next_proxy = 0;
    let result = (|| -> Result<()> {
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
                    if cap.io.queued_frames() >= crate::stream::GUEST_DATA_QUEUE {
                        cap.backpressure_drops = cap.backpressure_drops.saturating_add(1);
                        continue;
                    }
                    let result = (|| -> Result<()> {
                        cap.refresh(&mut env(&identity, &mut sender, &mut labels), wall, now)?;
                        cap.link.send_ip(
                            &mut env(&identity, &mut sender, &mut labels),
                            &cap.ctx,
                            &packet,
                            wall,
                            now,
                        )?;
                        cap.drain(&mut env(&identity, &mut sender, &mut labels), wall, now)
                    })();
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
                let bytes = match input.try_recv() {
                    Ok(Some(bytes)) => bytes,
                    Ok(None) => {
                        stop = true;
                        break;
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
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
            std::thread::sleep(Duration::from_millis(1));
        }
        Ok(())
    })();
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
    emit(
        json!({"event":"guest_stopped","ordinary_member_node_created":false,"public_deployment_allowed":false}),
    )
}

#[cfg(test)]
mod cleanup_tests {
    use super::*;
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
