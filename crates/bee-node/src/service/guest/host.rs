//! Guest TCP consumer. Call `close` before dropping the host so owned labels retire.
use super::{budget::Ledger, bundle::refresh as credentials};
use crate::{Bucket, Node, service::guest_admission::Initial, stream::Framed, tcp::Carrier};
use bee_core::RpcFailure;
use bee_core::{
    Error, Result,
    service::{
        channel::VerifiedGuestContext,
        grant::Capability,
        guest_control::refresh::{Channel, Handshake},
        leaf::Mapping,
        link::{Env, Link},
    },
};
use bee_wire::guest::refresh as credential_wire;
use bee_wire::{FrameKind, classify};
use std::{
    collections::{BTreeMap, VecDeque},
    io::ErrorKind,
    net::{IpAddr, SocketAddr, TcpListener},
};

const CLIENTS: usize = 32;
const FLOWS: usize = 64;
const ACCOUNTS: usize = 1024;
const DEADLINE: u64 = 10_000;
const PULL_CLIENTS: usize = 4;
const PULL_DEADLINE: u64 = 5_000;
type Key = ([u8; 32], usize);

#[derive(Clone)]
pub(crate) struct Binding {
    pub grant: [u8; 32],
    pub index: usize,
    pub guest: [u8; 32],
    pub cap: Capability,
    pub mapping: Mapping,
    pub connections: u16,
    pub rate: u32,
}

struct Active {
    link: Link,
    context: VerifiedGuestContext,
    local_service: Option<[u8; 16]>,
    binding: Binding,
    flows: usize,
    ready: bool,
    started: u64,
    billing: [u8; 32],
}
impl Active {
    fn key(&self) -> Key {
        (self.binding.grant, self.binding.index)
    }
    fn close(&mut self, node: &mut Node, wall: u64, now: u64) {
        let _ = self.link.close(&mut env(node), &self.context, wall, now);
        self.ready = false;
        self.flows = 0;
    }
    fn refresh(&mut self, node: &mut Node, wall: u64, now: u64) -> Result<()> {
        self.ready = false;
        // Retain the last context if reminting fails: close still unconditionally retires labels.
        self.context = node.guest_context(
            self.binding.grant,
            self.binding.index,
            self.local_service,
            wall,
            now,
        )?;
        let mapping = Mapping::new(&self.context)?;
        if mapping != self.binding.mapping {
            return Err(Error::Service(bee_core::ServiceError::GuestMappingChanged));
        }
        self.link.tick(&mut env(node), &self.context, wall, now)?;
        self.update(node, wall, now)
    }
    fn update(&mut self, node: &mut Node, wall: u64, now: u64) -> Result<()> {
        self.flows = self
            .link
            .active_flows(&mut env(node), &self.context, wall, now)?;
        self.ready = self.link.ready(&mut env(node), &self.context, wall, now)?;
        self.binding.connections = self.context.connection_share();
        self.binding.rate = self.context.rate_share();
        Ok(())
    }
    fn drain(&mut self, node: &mut Node, io: &mut Carrier, wall: u64, now: u64) -> Result<()> {
        for frame in self
            .link
            .drain_outgoing(&mut env(node), &self.context, wall, now)?
        {
            if classify(&frame) == FrameKind::Control {
                io.charge_control()?;
            }
            io.enqueue(&frame)?;
        }
        Ok(())
    }
}
struct Staged {
    link: Link,
    context: VerifiedGuestContext,
    admission: bee_wire::guest::Admission,
}

enum Pull {
    Challenge(Box<Handshake>),
    Reply {
        channel: Channel,
        bytes: Vec<u8>,
        offset: usize,
    },
    Done,
}

struct Client {
    io: Carrier,
    peer: SocketAddr,
    accepted: u64,
    active: Option<Active>,
    staged: Option<Staged>,
    pending_initial: Option<Vec<u8>>,
    pull: Option<Pull>,
}
struct Rate {
    share: u32,
    bucket: Bucket,
}

enum Listener {
    Lab(crate::runtime::Io<TcpListener>),
    #[cfg(target_os = "linux")]
    Native(crate::stream::NativeTcpListener),
}

pub(crate) struct Host {
    listener: Option<Listener>,
    address: SocketAddr,
    clients: Vec<Client>,
    budget: Ledger,
    reclaimed_generation: Option<u64>,
    backpressure_drops: u64,
    rates: BTreeMap<Key, Rate>,
    received: VecDeque<(Key, Vec<u8>)>,
    closed: bool,
    rejected: u64,
    pull_rate: Bucket,
    last_error: Option<String>,
}

fn env(node: &mut Node) -> Env<'_> {
    Env {
        identity: &node.identity,
        sender: &mut node.signer,
        labels: &mut node.path_runtime.paths.labels,
    }
}

fn collision(a: Mapping, b: Mapping) -> bool {
    [a.guest4(), a.member4()]
        .iter()
        .any(|ip| [b.guest4(), b.member4()].contains(ip))
        || [a.guest6(), a.member6()]
            .iter()
            .any(|ip| [b.guest6(), b.member6()].contains(ip))
}

// This selects only a paired Member -> Guest address; Guard still validates the actual TCP sender.
fn selects(mapping: Mapping, packet: &[u8]) -> bool {
    paired_addresses(
        packet,
        &mapping.member4().octets(),
        &mapping.guest4().octets(),
        &mapping.member6().octets(),
        &mapping.guest6().octets(),
    )
}

fn paired_addresses(
    packet: &[u8],
    member4: &[u8; 4],
    guest4: &[u8; 4],
    member6: &[u8; 16],
    guest6: &[u8; 16],
) -> bool {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= 20 => packet[12..16] == *member4 && packet[16..20] == *guest4,
        Some(6) if packet.len() >= 40 => packet[8..24] == *member6 && packet[24..40] == *guest6,
        _ => false,
    }
}

fn guest_control(
    node: &mut Node,
    link: &mut Link,
    context: &VerifiedGuestContext,
    frame: &[u8],
    wall: u64,
    now: u64,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    let permit = node.native_io.native.clone();
    let mut env = Env {
        identity: &node.identity,
        sender: &mut node.signer,
        labels: &mut node.path_runtime.paths.labels,
    };
    link.handle_control_if(
        &mut env,
        context,
        frame,
        wall,
        now,
        || {
            node.admission.signature(now)?;
            node.stats.signature_checks += 1;
            Ok(())
        },
        || {
            #[cfg(target_os = "linux")]
            if let Some(permit) = &permit {
                permit.core().charge_control(1)?;
            }
            Ok(())
        },
    )?;
    Ok(())
}

impl Host {
    #[cfg(test)]
    pub(crate) fn bind(
        bind: SocketAddr,
        path: &std::path::Path,
        network: bee_core::NetworkId,
        owner: bee_core::NodeId,
        initialize: bool,
    ) -> Result<Self> {
        Self::bind_with_budget(bind, || Ledger::open(path, network, owner, initialize))
    }

    pub(crate) fn bind_with_budget(
        bind: SocketAddr,
        budget: impl FnOnce() -> Result<Ledger>,
    ) -> Result<Self> {
        // An ordinary OS listener carries the guest control plane, which is unauthenticated up to
        // `guest_initial`: only a permit-less deployment that declared no host policy reaches
        // this entry, so it stays on loopback unless the operator asked for more. A declared
        // off-host address can only come from `bind_native`, which checks it against the permit.
        // Port 0 asks the OS to choose, so only the address shape is a precondition here.
        if !bind.ip().is_loopback() {
            return Err(Error::Invalid("SERVICE_GUEST_LOOPBACK_REQUIRED"));
        }
        let listener = TcpListener::bind(bind)?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        Ok(Self::open(
            Listener::Lab(listener.into()),
            address,
            budget()?,
        ))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn bind_native(
        node: &Node,
        permit: &crate::permit::HostPermit,
        bind: SocketAddr,
        budget: Ledger,
    ) -> Result<Self> {
        Self::native_context(node, permit)?;
        if bind.port() == 0 {
            return Err(Error::Invalid("SERVICE_GUEST_PORT_ZERO"));
        }
        let mut listener = crate::stream::native_listener(permit, bind)?;
        let address = listener.local_addr()?;
        Ok(Self::open(Listener::Native(listener), address, budget))
    }

    #[cfg(target_os = "linux")]
    fn native_context(node: &Node, permit: &crate::permit::HostPermit) -> Result<()> {
        if !node
            .native_io
            .native
            .as_ref()
            .is_some_and(|native| native.shares_state(permit))
            || permit.network_id() != node.trust.network
            || permit.local_node_id() != node.id()
        {
            return Err(Error::Service(
                bee_core::ServiceError::GuestNativeContextMismatch,
            ));
        }
        permit.check()
    }

    fn open(listener: Listener, address: SocketAddr, budget: Ledger) -> Self {
        Self {
            listener: Some(listener),
            address,
            clients: Vec::new(),
            budget,
            reclaimed_generation: None,
            backpressure_drops: 0,
            rates: BTreeMap::new(),
            received: VecDeque::new(),
            closed: false,
            rejected: 0,
            pull_rate: Bucket::new(8, 4),
            last_error: None,
        }
    }

    pub(crate) fn endpoints(&self) -> impl Iterator<Item = IpAddr> + '_ {
        std::iter::once(self.address.ip()).chain(self.clients.iter().map(|client| client.peer.ip()))
    }

    pub(crate) fn reject_binding(
        &mut self,
        key: Key,
        error: &Error,
        node: &mut Node,
        wall: u64,
        now: u64,
    ) {
        if let Some(index) = self.clients.iter().position(|client| {
            client
                .active
                .as_ref()
                .is_some_and(|active| active.key() == key)
        }) {
            let mut client = self.clients.remove(index);
            self.failure(error);
            self.retire(&mut client, node, wall, now);
        }
    }

    pub(crate) fn address(&self) -> Result<SocketAddr> {
        if self.closed {
            return Err(Error::Service(bee_core::ServiceError::GuestHostClosed));
        }
        Ok(self.address)
    }
    pub(crate) fn diagnostics(&self) -> (usize, u64, Option<&str>) {
        (
            self.clients.len(),
            self.rejected,
            self.last_error.as_deref(),
        )
    }
    fn failure(&mut self, error: &Error) {
        self.rejected = self.rejected.saturating_add(1);
        self.last_error = Some(error.to_string().chars().take(256).collect());
    }
    pub(crate) fn total_flows(&self) -> usize {
        self.clients
            .iter()
            .filter_map(|client| client.active.as_ref())
            .map(|a| a.flows)
            .sum()
    }

    pub(crate) fn backpressure_drops(&self) -> u64 {
        self.backpressure_drops
    }
    fn retire(&mut self, client: &mut Client, node: &mut Node, wall: u64, now: u64) {
        if let Some(active) = &mut client.active {
            active.close(node, wall, now);
            self.received.retain(|(key, _)| *key != active.key());
        }
    }

    fn rate(&mut self, active: &Active, bytes: usize, now: u64) -> Result<bool> {
        let key = (active.billing, active.binding.index);
        let share = active.context.rate_share();
        if !self.rates.contains_key(&key) {
            if self.rates.len() >= ACCOUNTS {
                return Err(Error::Rpc(RpcFailure::GuestRateTableFull));
            }
            self.rates.insert(
                key,
                Rate {
                    share,
                    bucket: Bucket::new(u64::from(share), u64::from(share)),
                },
            );
        }
        let rate = self.rates.get_mut(&key).expect("inserted rate");
        if rate.share != share {
            return Err(Error::Service(
                bee_core::ServiceError::GuestRateShareChanged,
            ));
        }
        Ok(rate.bucket.take(bytes, now))
    }

    fn charge(&mut self, active: &Active, bytes: usize) -> Result<()> {
        self.budget.charge(
            active.billing,
            active.binding.index as u8,
            active.context.byte_share(),
            bytes as u64,
        )
    }

    fn initial(
        &mut self,
        client: &mut Client,
        node: &mut Node,
        frame: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let initial = match node.guest_initial(client.peer, frame, wall, now) {
            Err(Error::Rpc(RpcFailure::ServiceCommitBusy)) => {
                client.pending_initial = Some(frame.to_vec());
                return Ok(());
            }
            result => result?,
        };
        match initial {
            Initial::Retry(frame) => client.io.enqueue(&frame)?,
            Initial::Accepted(accepted) => {
                #[cfg(target_os = "linux")]
                if let Some(permit) = &node.native_io.native {
                    permit.core().charge_control(1)?;
                }
                let context = accepted.context;
                let admission = accepted.initial.admission().clone();
                let mut link =
                    Link::accept_verified(&mut env(node), &context, accepted.initial, wall, now)?;
                for reply in link.drain_outgoing(&mut env(node), &context, wall, now)? {
                    client.io.charge_control()?;
                    client.io.enqueue(&reply)?;
                }
                client.staged = Some(Staged {
                    link,
                    context,
                    admission,
                });
            }
        }
        Ok(())
    }

    fn activate(
        &mut self,
        client: &mut Client,
        node: &mut Node,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let Some(staged) = client
            .staged
            .as_ref()
            .filter(|s| s.link.neighbor_authenticated())
        else {
            return Ok(());
        };
        let (context, local_service) =
            node.authorize_guest_initial(&staged.admission, wall, now, true)?;
        let binding = Binding {
            grant: context.grant_id(),
            index: context.cap_index(),
            guest: context.guest_id(),
            cap: context.capability(),
            mapping: Mapping::new(&context)?,
            connections: context.connection_share(),
            rate: context.rate_share(),
        };
        let (billing, versions) = node
            .service_plane
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?
            .guests
            .billing_scope(binding.grant)?;
        let same_cap = |a: &Active| {
            a.billing == billing
                && a.binding.index == binding.index
                && a.binding.guest == binding.guest
        };
        if self
            .clients
            .iter()
            .filter_map(|c| c.active.as_ref())
            .any(|a| !same_cap(a) && collision(a.binding.mapping, binding.mapping))
        {
            return Err(Error::Service(
                bee_core::ServiceError::GuestMappingCollision,
            ));
        }
        self.budget.bind_lineage(billing, &versions)?;
        let mut i = 0;
        while i < self.clients.len() {
            if self.clients[i].active.as_ref().is_some_and(same_cap) {
                let mut old = self.clients.remove(i);
                self.retire(&mut old, node, wall, now);
            } else {
                i += 1;
            }
        }
        let staged = client.staged.take().expect("authenticated");
        let mut active = Active {
            link: staged.link,
            context,
            local_service,
            binding,
            billing,
            flows: 0,
            ready: false,
            started: now,
        };
        self.rate(&active, 0, now)?;
        active.update(node, wall, now)?;
        active.drain(node, &mut client.io, wall, now)?;
        client.active = Some(active);
        Ok(())
    }

    fn start_pull(
        &mut self,
        client: &mut Client,
        node: &Node,
        frame: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        client.pull = Some(Pull::Done);
        if self
            .clients
            .iter()
            .filter(|client| client.pull.is_some())
            .count()
            >= PULL_CLIENTS
            || !self.pull_rate.take(1, now)
            || node.access_gate.management_view.is_none()
        {
            return Err(Error::Service(
                bee_core::ServiceError::GuestCredentialUnavailable,
            ));
        }
        client.io.charge_control()?;
        let (handshake, reply) =
            Handshake::respond(&node.identity, node.trust.network, frame, wall)?;
        client.io.enqueue(&reply)?;
        client.pull = Some(Pull::Challenge(Box::new(handshake)));
        Ok(())
    }

    fn poll_pull(client: &mut Client, node: &Node, wall: u64, now: u64) -> Result<()> {
        if now.saturating_sub(client.accepted) >= PULL_DEADLINE {
            return Err(Error::Service(
                bee_core::ServiceError::GuestCredentialDeadline,
            ));
        }
        let mut frames = client.io.poll(now)?.into_iter();
        let Some(first) = frames.next() else {
            match client.pull.as_mut() {
                Some(Pull::Reply {
                    channel,
                    bytes,
                    offset,
                }) => {
                    for _ in 0..4 {
                        if *offset >= bytes.len() || client.io.queued_frames() >= 8 {
                            break;
                        }
                        let end = (*offset + credential_wire::CHUNK_BYTES).min(bytes.len());
                        client.io.enqueue(&channel.chunk(&bytes[*offset..end])?)?;
                        *offset = end;
                    }
                    if *offset == bytes.len() {
                        client.pull = Some(Pull::Done);
                    }
                }
                Some(Pull::Done) if client.io.queued_frames() == 0 => {
                    return Err(Error::Service(bee_core::ServiceError::GuestCredentialDone));
                }
                _ => {}
            }
            return Ok(());
        };
        if frames.next().is_some() {
            return Err(Error::Service(
                bee_core::ServiceError::GuestCredentialPipelined,
            ));
        }
        let Some(Pull::Challenge(handshake)) = client.pull.replace(Pull::Done) else {
            return Err(Error::Service(
                bee_core::ServiceError::GuestCredentialPipelined,
            ));
        };
        client.io.charge_control()?;
        let (mut channel, guest, query) = handshake.accept(node.trust.network, &first, wall)?;
        let (reply, bytes) = credentials::answer(node, guest, query, wall, now)?;
        client.io.enqueue(&channel.reply(&node.identity, reply)?)?;
        client.pull = Some(Pull::Reply {
            channel,
            bytes,
            offset: 0,
        });
        Ok(())
    }

    fn frame(
        &mut self,
        client: &mut Client,
        node: &mut Node,
        frame: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let Some(active) = &mut client.active else {
            if let Some(staged) = &mut client.staged {
                if classify(frame) != FrameKind::Control {
                    return Ok(());
                }
                match guest_control(node, &mut staged.link, &staged.context, frame, wall, now) {
                    Err(error) if Link::needs_reauth(&error) => {
                        let (fresh, _) =
                            node.authorize_guest_initial(&staged.admission, wall, now, false)?;
                        staged.context = fresh;
                        return guest_control(
                            node,
                            &mut staged.link,
                            &staged.context,
                            frame,
                            wall,
                            now,
                        );
                    }
                    result => return result,
                }
            }
            if credential_wire::kind(frame) == Some(credential_wire::HELLO) {
                return self.start_pull(client, node, frame, wall, now);
            }
            return self.initial(client, node, frame, wall, now);
        };
        match classify(frame) {
            FrameKind::Control => {
                guest_control(node, &mut active.link, &active.context, frame, wall, now)?;
            }
            FrameKind::Data => {
                active
                    .link
                    .handle_data(&mut env(node), &active.context, frame, wall, now)?;
            }
            _ => return Err(Error::Service(bee_core::ServiceError::GuestFrameNotAllowed)),
        }
        active.update(node, wall, now)?;
        if self.total_flows() + active.flows > FLOWS {
            return Err(Error::Rpc(RpcFailure::GuestTotalFlowLimit));
        }
        while let Some(length) = active
            .link
            .peek_received(&mut env(node), &active.context, wall, now)?
            .map(<[u8]>::len)
        {
            if self.received.len() >= CLIENTS || !self.rate(active, length, now)? {
                active
                    .link
                    .discard_received(&mut env(node), &active.context, wall, now)?;
                break;
            }
            self.charge(active, length)?;
            let Some(packet) =
                active
                    .link
                    .take_received(&mut env(node), &active.context, wall, now)?
            else {
                continue;
            };
            active.update(node, wall, now)?;
            if self.total_flows() + active.flows > FLOWS {
                return Err(Error::Rpc(RpcFailure::GuestTotalFlowLimit));
            }
            self.received.push_back((active.key(), packet));
        }
        active.drain(node, &mut client.io, wall, now)
    }

    fn reclaim_retired(&mut self, node: &Node) -> Result<()> {
        let Some(plane) = &node.service_plane else {
            return Ok(());
        };
        let generation = plane.store.generation()?;
        if self.reclaimed_generation != Some(generation) {
            let retired = plane.guests.retired_budget_accounts()?;
            self.budget.reclaim(&retired)?;
            self.rates.retain(|(grant, _), _| !retired.contains(grant));
            self.reclaimed_generation = Some(generation);
        }
        Ok(())
    }

    fn check(&mut self, node: &Node) -> Result<()> {
        #[cfg(target_os = "linux")]
        match self.listener.as_mut() {
            Some(Listener::Native(listener)) => {
                Self::native_context(node, listener.permit())?;
                listener.local_addr()?;
            }
            _ if node.native_io.native.is_some() => {
                return Err(Error::Service(
                    bee_core::ServiceError::GuestNativeContextMismatch,
                ));
            }
            _ => {}
        }
        let _ = node;
        Ok(())
    }

    fn check_client(&self, client: &mut Client) -> Result<()> {
        #[cfg(target_os = "linux")]
        if let Some(Listener::Native(listener)) = &self.listener {
            let Carrier::Native { frames, .. } = &mut client.io else {
                return Err(Error::Service(
                    bee_core::ServiceError::GuestNativeContextMismatch,
                ));
            };
            if !listener.permit().shares_state(frames.permit()) {
                return Err(Error::Service(
                    bee_core::ServiceError::GuestNativeContextMismatch,
                ));
            }
            frames.check_live()?;
        }
        let _ = client;
        Ok(())
    }

    fn accept(&mut self, now: u64) -> Result<(Carrier, SocketAddr)> {
        match self
            .listener
            .as_mut()
            .ok_or(Error::Service(bee_core::ServiceError::GuestHostClosed))?
        {
            Listener::Lab(listener) => {
                let (socket, peer) =
                    listener.try_io(tokio::io::Interest::READABLE, |listener| listener.accept())?;
                Ok((Carrier::Lab(Framed::guest(socket, now)?), peer))
            }
            #[cfg(target_os = "linux")]
            Listener::Native(listener) => {
                let mut frames = listener.accept(now)?.into_guest();
                let local = frames.local_addr()?;
                let remote = frames.peer_addr()?;
                Ok((
                    Carrier::Native {
                        frames: Box::new(frames),
                        local,
                        remote,
                    },
                    remote,
                ))
            }
        }
    }

    pub(in crate::service) fn accept_clients(
        &mut self,
        node: &mut Node,
        wall: u64,
        now: u64,
        mut accept: impl FnMut(&mut Self, u64) -> Result<(Carrier, SocketAddr)>,
    ) -> Result<()> {
        for _ in 0..4 {
            if self.clients.len() >= CLIENTS {
                break;
            }
            match accept(self, now) {
                Ok((io, peer)) => self.clients.push(Client {
                    io,
                    peer,
                    accepted: now,
                    active: None,
                    staged: None,
                    pending_initial: None,
                    pull: None,
                }),
                Err(Error::Io(error)) if error.kind() == ErrorKind::WouldBlock => break,
                Err(Error::Io(error))
                    if matches!(
                        error.kind(),
                        ErrorKind::ConnectionAborted
                            | ErrorKind::ConnectionReset
                            | ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(error) => {
                    self.close(node, wall, now);
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    pub(crate) fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let mut readiness = crate::runtime::Readiness::default();
        if self.clients.len() < CLIENTS
            && let Some(listener) = &mut self.listener
        {
            readiness.add(match listener {
                Listener::Lab(listener) => listener.poll_read_ready(cx),
                #[cfg(target_os = "linux")]
                Listener::Native(listener) => listener.poll_ready(cx),
            });
        }
        for client in &mut self.clients {
            readiness.add(client.io.poll_ready(cx));
        }
        readiness.finish()
    }

    pub(crate) fn poll(&mut self, node: &mut Node, wall: u64, now: u64) -> Result<()> {
        if self.closed {
            return Err(Error::Service(bee_core::ServiceError::GuestHostClosed));
        }
        if let Err(error) = self.budget.ensure_healthy() {
            self.close(node, wall, now);
            return Err(error);
        }
        if let Err(error) = self.check(node) {
            self.close(node, wall, now);
            return Err(error);
        }
        if self.pause_pending(node) {
            return Ok(());
        }
        self.reclaim_retired(node)?;
        self.accept_clients(node, wall, now, Self::accept)?;
        self.poll_clients(node, wall, now, Self::poll_client)
    }

    fn pause_pending(&mut self, node: &Node) -> bool {
        if !node.management_pending() && !node.service_pending() {
            return false;
        }
        for client in &mut self.clients {
            if let Some(active) = &mut client.active {
                active.ready = false;
            }
        }
        self.received.clear();
        true
    }

    fn poll_client(
        &mut self,
        client: &mut Client,
        node: &mut Node,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.check_client(client)?;
        if client.pull.is_some() {
            return Self::poll_pull(client, node, wall, now);
        }
        if client.staged.is_some() && now.saturating_sub(client.accepted) >= DEADLINE {
            return Err(Error::Service(bee_core::ServiceError::GuestInitialDeadline));
        }
        match self.activate(client, node, wall, now) {
            Ok(()) => {}
            Err(Error::Rpc(RpcFailure::ServiceCommitBusy))
            | Err(Error::Rpc(RpcFailure::ManagementGuestAddressPending)) => {
                return Ok(());
            }
            Err(error) => return Err(error),
        }
        if let Some(active) = &mut client.active {
            active.refresh(node, wall, now)?;
            if !active.ready && now.saturating_sub(active.started) >= DEADLINE {
                return Err(Error::Service(
                    bee_core::ServiceError::GuestHandshakeDeadline,
                ));
            }
            if self.total_flows() + active.flows > FLOWS {
                return Err(Error::Rpc(RpcFailure::GuestTotalFlowLimit));
            }
            active.drain(node, &mut client.io, wall, now)?;
        } else if now.saturating_sub(client.accepted) >= DEADLINE {
            return Err(Error::Service(bee_core::ServiceError::GuestInitialDeadline));
        }
        if let Some(frame) = client.pending_initial.take() {
            self.initial(client, node, &frame, wall, now)?;
            if client.pending_initial.is_some() {
                return Ok(());
            }
        }
        for frame in client.io.poll(now)? {
            if client.pull.is_some() {
                return Err(Error::Service(
                    bee_core::ServiceError::GuestCredentialPipelined,
                ));
            }
            if client.pending_initial.is_some() {
                return Err(Error::Service(
                    bee_core::ServiceError::GuestInitialPipelined,
                ));
            }
            self.frame(client, node, &frame, wall, now)?;
        }
        Ok(())
    }

    fn poll_clients(
        &mut self,
        node: &mut Node,
        wall: u64,
        now: u64,
        mut operation: impl FnMut(&mut Self, &mut Client, &mut Node, u64, u64) -> Result<()>,
    ) -> Result<()> {
        // Duplicates may remove other clients; visit each surviving socket at most once.
        let peers: Vec<_> = self.clients.iter().map(|client| client.peer).collect();
        for peer in peers {
            if self.pause_pending(node) {
                break;
            }
            let Some(index) = self.clients.iter().position(|client| client.peer == peer) else {
                continue;
            };
            let mut client = self.clients.remove(index);
            match operation(self, &mut client, node, wall, now) {
                Ok(()) | Err(Error::Rpc(RpcFailure::ServiceCommitBusy)) => {
                    self.clients.push(client)
                }
                Err(_) if client.pull.is_some() => {}
                Err(error) => {
                    self.failure(&error);
                    self.retire(&mut client, node, wall, now);
                }
            }
            if let Err(error) = self.budget.ensure_healthy() {
                self.close(node, wall, now);
                return Err(error);
            }
            // An earlier client can start a commit in this very batch.
            if self.pause_pending(node) {
                break;
            }
        }
        Ok(())
    }

    pub(crate) fn send_ip(
        &mut self,
        node: &mut Node,
        packet: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if self.closed || self.budget.ensure_healthy().is_err() {
            self.close(node, wall, now);
            return Err(Error::Service(bee_core::ServiceError::GuestHostUnavailable));
        }
        if let Err(error) = self.check(node) {
            self.close(node, wall, now);
            return Err(error);
        }
        if node.management_pending() || node.service_pending() {
            return Ok(());
        }
        let Some(index) = self.clients.iter().position(|client| {
            client
                .active
                .as_ref()
                .is_some_and(|a| a.ready && selects(a.binding.mapping, packet))
        }) else {
            return Ok(());
        };
        let mut client = self.clients.remove(index);
        let result = (|| {
            self.check_client(&mut client)?;
            let active = client.active.as_mut().expect("selected link");
            active.refresh(node, wall, now)?;
            if client.io.queued_frames() >= crate::stream::GUEST_DATA_QUEUE {
                self.backpressure_drops = self.backpressure_drops.saturating_add(1);
                return active.drain(node, &mut client.io, wall, now);
            }
            if !active.ready || !self.rate(active, packet.len(), now)? {
                return Ok(());
            }
            if !active
                .link
                .send_ip(&mut env(node), &active.context, packet, wall, now)?
            {
                return active.drain(node, &mut client.io, wall, now);
            }
            active.update(node, wall, now)?;
            if self.total_flows() + active.flows > FLOWS {
                return Err(Error::Rpc(RpcFailure::GuestTotalFlowLimit));
            }
            // No encrypted frame is moved to the socket queue until this sync reservation succeeds.
            self.charge(active, packet.len())?;
            active.drain(node, &mut client.io, wall, now)
        })();
        let result = match result {
            Err(Error::Rpc(RpcFailure::ServiceCommitBusy)) => {
                self.clients.insert(index, client);
                self.pause_pending(node);
                Ok(())
            }
            Err(error) => {
                self.failure(&error);
                self.retire(&mut client, node, wall, now);
                Err(error)
            }
            Ok(()) => {
                self.clients.insert(index, client);
                Ok(())
            }
        };
        if let Err(error) = self.budget.ensure_healthy() {
            self.close(node, wall, now);
            return Err(error);
        }
        result
    }

    #[cfg(test)]
    pub(crate) fn deliver(&mut self, write: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
        self.deliver_configured(|_| true, write)
    }

    /// The nonblocking sink must accept a whole IP before it is removed from this queue.
    pub(crate) fn deliver_configured(
        &mut self,
        configured: impl Fn(Key) -> bool,
        mut write: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        if self.closed {
            return Err(Error::Service(bee_core::ServiceError::GuestHostClosed));
        }
        #[cfg(target_os = "linux")]
        if let Some(Listener::Native(listener)) = &mut self.listener {
            listener.local_addr()?;
        }
        for _ in 0..CLIENTS {
            let Some((key, _)) = self.received.front() else {
                break;
            };
            let key = *key;
            if !configured(key) {
                self.received.pop_front();
                continue;
            }
            let Some(index) = self.clients.iter().position(|client| {
                client
                    .active
                    .as_ref()
                    .is_some_and(|active| active.key() == key)
            }) else {
                self.received.pop_front();
                continue;
            };
            let mut client = self.clients.remove(index);
            let checked = self.check_client(&mut client);
            self.clients.insert(index, client);
            checked?;
            let (_, packet) = self.received.front().expect("checked queued packet");
            match write(packet) {
                Ok(()) => {
                    self.received.pop_front();
                }
                Err(Error::Io(error)) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn test_rate(&mut self, grant: [u8; 32], index: usize) -> &mut Bucket {
        &mut self
            .rates
            .get_mut(&(grant, index))
            .expect("test accepted account")
            .bucket
    }
    #[cfg(test)]
    pub(crate) fn take_received(&mut self) -> Option<Vec<u8>> {
        self.received.pop_front().map(|(_, packet)| packet)
    }

    /// Snapshot of the last fresh poll/send_ip; the runner must poll before reconciling routes.
    pub(crate) fn bindings(&self) -> Vec<Binding> {
        self.clients
            .iter()
            .filter_map(|client| client.active.as_ref())
            .filter(|active| active.ready)
            .map(|active| active.binding.clone())
            .collect()
    }

    pub(crate) fn close(&mut self, node: &mut Node, wall: u64, now: u64) {
        for mut client in std::mem::take(&mut self.clients) {
            self.retire(&mut client, node, wall, now);
        }
        self.received.clear();
        self.listener.take();
        self.closed = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_commit_started_mid_batch_pauses_other_clients_without_retirement() {
        let mut lab = crate::service::tests::enabled();
        let node = &mut lab.nodes[1];
        let mut host = Host::bind(
            "127.0.0.1:0".parse().unwrap(),
            &lab.dir.join("paused-host"),
            node.trust.network,
            node.id(),
            true,
        )
        .unwrap();
        let mut clients = Vec::new();
        let mut peers = Vec::new();
        for _ in 0..2 {
            let (client, server) = crate::stream::lab_pair(2000).unwrap();
            let peer = server.peer_addr().unwrap();
            peers.push(peer);
            clients.push(client);
            host.clients.push(Client {
                io: Carrier::Lab(server),
                peer,
                accepted: 2000,
                active: None,
                staged: None,
                pending_initial: None,
                pull: None,
            });
        }
        host.received.push_back((([1; 32], 0), vec![1; 20]));
        node.service_plane.as_ref().unwrap().store.pause_for_test();
        let mut visited = 0;
        host.poll_clients(node, 1002, 2000, |_, _, node, wall, now| {
            visited += 1;
            node.submit_policy(
                crate::service::Event {
                    key: crate::service::Key::guest_epoch(),
                    effect: bee_core::service::policy::Effect::Allow,
                    parents: vec![],
                },
                u64::MAX,
                wall,
                now,
            )?;
            Ok(())
        })
        .unwrap();
        assert_eq!(visited, 1, "a new commit must pause the rest of this batch");
        assert!(
            peers
                .iter()
                .all(|peer| host.clients.iter().any(|client| client.peer == *peer))
        );
        assert!(host.received.is_empty());
        node.service_plane
            .as_ref()
            .unwrap()
            .store
            .release_for_test();
        crate::runtime::handle()
            .block_on(node.flush_service())
            .unwrap();
        visited = 0;
        host.poll_clients(node, 1002, 2000, |_, _, _, _, _| {
            visited += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(
            visited, 2,
            "clients must be available for revalidation after commit"
        );
        host.poll_clients(node, 1002, 2000, |_, _, _, _, _| {
            Err(Error::Rpc(RpcFailure::ServiceCommitBusy))
        })
        .unwrap();
        assert_eq!(
            host.clients.len(),
            2,
            "a busy result must not retire a client"
        );
        host.poll_clients(node, 1002, 2000, |_, _, _, _, _| {
            Err(Error::Rpc(RpcFailure::GuestReceiveDenied))
        })
        .unwrap();
        assert!(
            host.clients.is_empty(),
            "real authorization failures still retire clients"
        );
    }

    #[test]
    fn ordinary_bind_stays_on_loopback_and_rejects_everything_else() {
        // The permit-less guest control plane has no host declaration behind it, so a wildcard,
        // a group, a broadcast and an ordinary off-host unicast address are all refused. Only a
        // loopback tuple reaches the OS listener.
        for address in [
            "0.0.0.0:49001",
            "[::]:49001",
            "224.0.0.1:49001",
            "255.255.255.255:49001",
            "192.0.2.10:49001",
            "[2001:db8::1]:49001",
        ] {
            assert!(
                matches!(
                    Host::bind(
                        address.parse().unwrap(),
                        std::path::Path::new("unused-budget"),
                        [1; 6],
                        [2; 32],
                        true
                    ),
                    Err(Error::Invalid("SERVICE_GUEST_LOOPBACK_REQUIRED"))
                ),
                "{address}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_context_requires_the_nodes_shared_capability() {
        let mut nodes = crate::experiment::setup_hop(2, &[], false).unwrap();
        let mut second = nodes.remove(1);
        let unrelated = crate::permit::tests::with_synthetic_native(&mut second, &[], |second| {
            second.native_io.native.as_ref().unwrap().clone()
        });
        assert!(Host::native_context(&nodes[0], &unrelated).is_err());
        crate::permit::tests::with_synthetic_native(&mut nodes[0], &[], |node| {
            let permit = node.native_io.native.as_ref().unwrap().clone();
            assert!(Host::native_context(node, &permit).is_ok());
            assert!(Host::native_context(node, &unrelated).is_err());
            let network = node.trust.network;
            node.trust.network = [0; 6];
            assert!(Host::native_context(node, &permit).is_err());
            node.trust.network = network;
            permit.close();
            assert!(Host::native_context(node, &permit).is_err());
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn switching_a_lab_host_to_native_retires_cached_delivery_and_listener() {
        use std::os::fd::AsRawFd;
        let mut nodes = crate::experiment::setup_hop(1, &[], false).unwrap();
        let path = std::env::temp_dir().join(format!(
            "guest-host-{:x?}",
            bee_core::random::<16>().unwrap()
        ));
        let mut host = Host::bind(
            "127.0.0.2:0".parse().unwrap(),
            &path,
            nodes[0].trust.network,
            nodes[0].id(),
            true,
        )
        .unwrap();
        let Some(Listener::Lab(listener)) = host.listener.as_ref() else {
            unreachable!("ordinary bind owns a lab listener");
        };
        let fd_path = format!("/proc/self/fd/{}", listener.as_raw_fd());
        let socket_identity = std::fs::read_link(&fd_path).unwrap();
        host.received.push_back((([1; 32], 0), vec![1; 20]));
        crate::permit::tests::with_synthetic_native(&mut nodes[0], &[], |node| {
            assert!(host.poll(node, 1000, 0).is_err());
            let mut delivered = false;
            assert!(
                host.deliver(|_| {
                    delivered = true;
                    Ok(())
                })
                .is_err()
            );
            assert!(!delivered);
            assert!(host.received.is_empty());
            assert!(host.listener.is_none());
            // A global port rebind can race other processes; verify this exact owned FD instead.
            assert_ne!(std::fs::read_link(&fd_path).ok(), Some(socket_identity));
        });
        drop(host);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn selects_only_the_member_to_guest_pair() {
        assert!(!paired_addresses(
            &[0x45; 19],
            &[1; 4],
            &[2; 4],
            &[3; 16],
            &[4; 16]
        ));
        let mut packet = [0u8; 20];
        packet[0] = 0x45;
        packet[12..16].copy_from_slice(&[1; 4]);
        packet[16..20].copy_from_slice(&[2; 4]);
        assert!(paired_addresses(
            &packet, &[1; 4], &[2; 4], &[3; 16], &[4; 16]
        ));
        assert!(!paired_addresses(
            &packet, &[2; 4], &[1; 4], &[3; 16], &[4; 16]
        ));
        let mut v6 = [0u8; 40];
        v6[0] = 0x60;
        v6[8..24].copy_from_slice(&[3; 16]);
        v6[24..40].copy_from_slice(&[4; 16]);
        assert!(paired_addresses(&v6, &[1; 4], &[2; 4], &[3; 16], &[4; 16]));
        assert!(!paired_addresses(&v6, &[1; 4], &[2; 4], &[4; 16], &[3; 16]));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_guest_initial_charges_native_control_budget() {
        let (mut lab, guest, grant, _) = crate::service::tests::guest_carrier_fixture();
        let net = lab.nodes[1].trust.network;
        let member = lab.nodes[1].id();
        let wall = 1004;
        let now = 4000;
        crate::runtime::handle()
            .block_on(lab.nodes[1].flush_service())
            .unwrap();
        let grant_bytes = lab.nodes[1]
            .service_plane
            .as_ref()
            .unwrap()
            .guests
            .snapshot()
            .into_iter()
            .find(|row| row.record.id().is_ok_and(|id| id == grant))
            .unwrap()
            .record
            .encode()
            .unwrap();
        let ledger = lab.dir.join("native-initial-control");
        let mut host =
            Host::bind("127.0.0.1:0".parse().unwrap(), &ledger, net, member, true).unwrap();
        let (_peer_stream, server) = crate::stream::lab_pair(now).unwrap();
        let peer = server.peer_addr().unwrap();
        let mut client = Client {
            io: Carrier::Lab(server),
            peer,
            accepted: now,
            active: None,
            staged: None,
            pending_initial: None,
            pull: None,
        };
        let mut sender = bee_core::control::ControlSender::default();
        let mut build_initial = |cookie| {
            let admission = bee_wire::guest::Admission {
                grant: grant_bytes.clone(),
                grant_id: grant,
                cap_index: 0,
                consent: None,
            };
            sender
                .encode_guest(
                    &guest,
                    net,
                    member,
                    &bee_core::control::Payload::Signal {
                        mode: bee_core::control::SessionMode::NeighborAuth,
                        id: [0xb1; 16],
                        step: 1,
                        cookie,
                        noise: vec![9; 32],
                        ticket: None,
                    },
                    Some(&admission),
                    wall,
                )
                .unwrap()
        };

        let retry = match lab.nodes[1]
            .guest_initial(peer, &build_initial([0; 16]), wall, now)
            .unwrap()
        {
            crate::service::guest_admission::Initial::Retry(bytes) => {
                bee_wire::cookie::Retry::decode(&bytes).unwrap()
            }
            crate::service::guest_admission::Initial::Accepted(_) => {
                panic!("cookie challenge required before verified admission")
            }
        };
        let exhausted_frame = build_initial(retry.cookie);
        let allowed_frame = build_initial(retry.cookie);

        crate::permit::tests::with_synthetic_native(&mut lab.nodes[1], &[], |node| {
            let permit = node.native_io.native.as_ref().unwrap().clone();
            // Drain to 0 control credits first -> verified initial must fail before staging.
            while permit.core().charge_control(1).is_ok() {}
            let err = host
                .initial(&mut client, node, &exhausted_frame, wall, now)
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    Error::Transport(bee_core::TransportError::NativeRateLimited)
                ),
                "expected NATIVE_RATE_LIMIT, got {err:?}"
            );
            assert!(client.staged.is_none());
            assert!(client.active.is_none());
        });

        // A fresh permit with 1 remaining control unit accepts once and consumes that unit.
        let mut total = 0usize;
        lab.nodes[1].native_io.native = None;
        crate::permit::tests::with_synthetic_native(&mut lab.nodes[1], &[], |node| {
            let permit = node.native_io.native.as_ref().unwrap().clone();
            while permit.core().charge_control(1).is_ok() {
                total += 1;
            }
            assert!(total > 0);
        });
        lab.nodes[1].native_io.native = None;
        crate::permit::tests::with_synthetic_native(&mut lab.nodes[1], &[], |node| {
            let permit = node.native_io.native.as_ref().unwrap().clone();
            for _ in 0..total - 1 {
                permit.core().charge_control(1).unwrap();
            }
            host.initial(&mut client, node, &allowed_frame, wall, now)
                .unwrap();
            assert!(client.staged.is_some());
            assert!(matches!(
                permit.core().charge_control(1),
                Err(Error::Transport(
                    bee_core::TransportError::NativeRateLimited
                ))
            ));
        });
    }
}
