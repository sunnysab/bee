//! Loopback-only Guest TCP consumer. Call `close` before dropping the host so owned labels retire.
use super::budget::Ledger;
use crate::{Bucket, Node, service::guest_admission::Initial, stream::Framed};
use mesh_core::{
    Error, NetworkId, NodeId, Result,
    control::{Payload, SessionMode},
    service::{
        channel::VerifiedGuestContext,
        grant::Capability,
        guest_control,
        leaf::Mapping,
        link::{Env, Link},
    },
};
use mesh_wire::{FrameKind, classify};
use std::{
    collections::{BTreeMap, VecDeque},
    io::ErrorKind,
    net::{SocketAddr, TcpListener, TcpStream},
    path::Path,
};

const CLIENTS: usize = 32;
const FLOWS: usize = 64;
const ACCOUNTS: usize = 1024;
const DEADLINE: u64 = 10_000;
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
    fn drain(
        &mut self,
        node: &mut Node,
        io: &mut Framed<TcpStream>,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        for frame in self
            .link
            .drain_outgoing(&mut env(node), &self.context, wall, now)?
        {
            io.enqueue(&frame)?;
        }
        Ok(())
    }
}
struct Client {
    io: Framed<TcpStream>,
    peer: SocketAddr,
    accepted: u64,
    active: Option<Active>,
}
struct Rate {
    share: u32,
    bucket: Bucket,
}

pub(crate) struct Host {
    listener: TcpListener,
    clients: Vec<Client>,
    budget: Ledger,
    data_input: Bucket,
    backpressure_drops: u64,
    rates: BTreeMap<Key, Rate>,
    received: VecDeque<(Key, Vec<u8>)>,
    closed: bool,
    rejected: u64,
    last_error: Option<String>,
}

fn env(node: &mut Node) -> Env<'_> {
    Env {
        identity: &node.identity,
        sender: &mut node.signer,
        labels: &mut node.paths.labels,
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

fn control_budget(node: &mut Node, frame: &[u8], now: u64) -> Result<()> {
    // One signature unit precedes even the bounded unsigned envelope shape parse.
    node.admission.signature(now)?;
    let parsed = mesh_wire::envelope::SignedFrame::decode(frame, guest_control::FRAME_MAX)?;
    if parsed.header.message_type == 1 {
        for _ in 1..8 {
            node.admission.signature(now)?;
        }
        if parsed.payload.get(16) == Some(&1) {
            let (payload, _) = mesh_wire::guest::decode_signal(parsed.payload)?;
            if matches!(
                payload,
                Payload::Signal {
                    mode: SessionMode::EndToEnd,
                    step: 1,
                    ..
                }
            ) {
                node.admission.handshake(now)?;
            }
        }
    }
    Ok(())
}

impl Host {
    pub(crate) fn bind(
        bind: SocketAddr,
        path: &Path,
        network: NetworkId,
        owner: NodeId,
        initialize: bool,
    ) -> Result<Self> {
        if !bind.ip().is_loopback() || bind.port() == 47818 {
            return Err(Error::Invalid("M6_GUEST_LOOPBACK_BIND_REQUIRED"));
        }
        let listener = TcpListener::bind(bind)?;
        if listener.local_addr()?.port() == 47818 {
            return Err(Error::Invalid("M6_GUEST_RESERVED_PORT"));
        }
        listener.set_nonblocking(true)?;
        let budget = Ledger::open(path, network, owner, initialize)?;
        Ok(Self {
            listener,
            clients: Vec::new(),
            budget,
            data_input: Bucket::new(4096, 4096),
            backpressure_drops: 0,
            rates: BTreeMap::new(),
            received: VecDeque::new(),
            closed: false,
            rejected: 0,
            last_error: None,
        })
    }

    pub(crate) fn address(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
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
        let key = active.key();
        let share = active.context.rate_share();
        if !self.rates.contains_key(&key) {
            if self.rates.len() >= ACCOUNTS {
                return Err(Error::Invalid("GUEST_RATE_TABLE_FULL"));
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
            return Err(Error::Invalid("GUEST_RATE_SHARE_CHANGED"));
        }
        Ok(rate.bucket.take(bytes, now))
    }

    fn charge(&mut self, active: &Active, bytes: usize) -> Result<()> {
        self.budget.charge(
            active.binding.grant,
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
        match node.guest_initial(client.peer, frame, wall, now)? {
            Initial::Retry(frame) => client.io.enqueue(&frame)?,
            Initial::Accepted(accepted) => {
                let context = accepted.context;
                let binding = Binding {
                    grant: context.grant_id(),
                    index: context.cap_index(),
                    guest: context.guest_id(),
                    cap: context.capability(),
                    mapping: Mapping::new(&context)?,
                    connections: context.connection_share(),
                    rate: context.rate_share(),
                };
                // Only an authenticated initial can replace an existing tuple.
                let mut index = 0;
                while index < self.clients.len() {
                    let duplicate = self.clients[index].active.as_ref().is_some_and(|a| {
                        a.binding.grant == binding.grant
                            && a.binding.index == binding.index
                            && a.binding.guest == binding.guest
                    });
                    if duplicate {
                        let mut old = self.clients.remove(index);
                        self.retire(&mut old, node, wall, now);
                    } else {
                        index += 1;
                    }
                }
                if self
                    .clients
                    .iter()
                    .filter_map(|c| c.active.as_ref())
                    .any(|a| collision(a.binding.mapping, binding.mapping))
                {
                    return Err(Error::Invalid("GUEST_MAPPING_COLLISION"));
                }
                let link = Link::accept(
                    &mut env(node),
                    &context,
                    accepted.admission,
                    frame,
                    wall,
                    now,
                )?;
                client.active = Some(Active {
                    link,
                    context,
                    local_service: accepted.local_service,
                    binding,
                    flows: 0,
                    ready: false,
                    started: now,
                });
                let active = client.active.as_mut().expect("accepted link");
                // Reserve the reconnect-stable rate account even before the first IP packet.
                self.rate(active, 0, now)?;
                active.update(node, wall, now)?;
                active.drain(node, &mut client.io, wall, now)?;
            }
        }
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
            return self.initial(client, node, frame, wall, now);
        };
        match classify(frame) {
            FrameKind::Control => {
                node.admission.packet(client.peer.ip(), now, &node.limits)?;
                control_budget(node, frame, now)?;
                active
                    .link
                    .handle_control(&mut env(node), &active.context, frame, wall, now)?;
            }
            FrameKind::Data => {
                if !self.data_input.take(1, now) {
                    return Ok(());
                }
                active
                    .link
                    .handle_data(&mut env(node), &active.context, frame, wall, now)?;
            }
            _ => return Err(Error::Invalid("GUEST_FRAME_NOT_ALLOWED")),
        }
        active.update(node, wall, now)?;
        if self.total_flows() + active.flows > FLOWS {
            return Err(Error::Invalid("GUEST_TOTAL_FLOW_LIMIT"));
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
                return Err(Error::Invalid("GUEST_TOTAL_FLOW_LIMIT"));
            }
            self.received.push_back((active.key(), packet));
        }
        active.drain(node, &mut client.io, wall, now)
    }

    pub(crate) fn poll(&mut self, node: &mut Node, wall: u64, now: u64) -> Result<()> {
        if self.closed {
            return Err(Error::Invalid("GUEST_HOST_CLOSED"));
        }
        if !self.budget.healthy() {
            self.close(node, wall, now);
            return Err(Error::Invalid("GUEST_BUDGET_POISONED"));
        }
        for _ in 0..4 {
            if self.clients.len() >= CLIENTS {
                break;
            }
            match self.listener.accept() {
                Ok((socket, peer)) => {
                    if let Ok(io) = Framed::guest(socket, now) {
                        self.clients.push(Client {
                            io,
                            peer,
                            accepted: now,
                            active: None,
                        });
                    }
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) => return Err(error.into()),
            }
        }
        // Remove the current client while operating so total_flows excludes exactly that link.
        // Duplicates may remove other clients; process each surviving socket at most once.
        let peers: Vec<_> = self.clients.iter().map(|client| client.peer).collect();
        for peer in peers {
            let Some(index) = self.clients.iter().position(|client| client.peer == peer) else {
                continue;
            };
            let mut client = self.clients.remove(index);
            let result = (|| {
                if let Some(active) = &mut client.active {
                    active.refresh(node, wall, now)?;
                    if !active.ready && now.saturating_sub(active.started) >= DEADLINE {
                        return Err(Error::Invalid("GUEST_HANDSHAKE_DEADLINE"));
                    }
                    if self.total_flows() + active.flows > FLOWS {
                        return Err(Error::Invalid("GUEST_TOTAL_FLOW_LIMIT"));
                    }
                    active.drain(node, &mut client.io, wall, now)?;
                } else if now.saturating_sub(client.accepted) >= DEADLINE {
                    return Err(Error::Invalid("GUEST_INITIAL_DEADLINE"));
                }
                for frame in client.io.poll(now)? {
                    self.frame(&mut client, node, &frame, wall, now)?;
                }
                Ok(())
            })();
            if let Err(error) = &result {
                self.failure(error);
                self.retire(&mut client, node, wall, now);
            } else {
                self.clients.push(client);
            }
            if !self.budget.healthy() {
                self.close(node, wall, now);
                return Err(Error::Invalid("GUEST_BUDGET_POISONED"));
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
        if self.closed || !self.budget.healthy() {
            self.close(node, wall, now);
            return Err(Error::Invalid("GUEST_HOST_UNAVAILABLE"));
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
                return Err(Error::Invalid("GUEST_TOTAL_FLOW_LIMIT"));
            }
            // No encrypted frame is moved to the socket queue until this sync reservation succeeds.
            self.charge(active, packet.len())?;
            active.drain(node, &mut client.io, wall, now)
        })();
        if let Err(error) = &result {
            self.failure(error);
            self.retire(&mut client, node, wall, now);
        } else {
            self.clients.insert(index, client);
        }
        if !self.budget.healthy() {
            self.close(node, wall, now);
            return Err(Error::Invalid("GUEST_BUDGET_POISONED"));
        }
        result
    }

    /// The nonblocking sink must accept a whole IP before it is removed from this queue.
    pub(crate) fn deliver(&mut self, mut write: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
        for _ in 0..CLIENTS {
            let Some((_, packet)) = self.received.front() else {
                break;
            };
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
        self.closed = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
