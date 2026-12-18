//! Local, authoritative DNS for an explicitly supplied mesh snapshot. There is no
//! forwarding, recursion, or discovery. Bind to a loopback or trusted mesh address:
//! this responder does not authenticate DNS clients. Publication and reachability
//! remain the caller's responsibility.

use bee_core::{
    NetworkId, NodeId,
    service::registry::{service_id, vip4, vip6},
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    sync::oneshot,
    task::{JoinHandle, JoinSet},
    time::{Instant, sleep_until, timeout},
};

pub const DEFAULT_DOMAIN: &str = "bee";
pub const DEFAULT_TTL: u32 = 30;
pub const MAX_ZONE_HOSTS: usize = 512;
pub const MAX_ZONE_SERVICES: usize = 256;
pub const MAX_ZONE_ALIASES: usize = bee_core::management::MAX_DNS_ALIASES;

/// 构建权威区时的失败原因。查询响应使用 Rcode，监听和传输错误使用 io::Error。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{}", self.code())]
pub enum ZoneError {
    NameTooLong,
    InvalidLabel,
    InvalidTtl,
    HostLimit,
    MissingHostAddress,
    HostCollision,
    ServiceLimit,
    InvalidServiceEndpoint,
    ServiceCollision,
    AliasLimit,
    AliasCollision,
    AliasCycle,
}

impl ZoneError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::NameTooLong => "DNS_NAME_TOO_LONG",
            Self::InvalidLabel => "DNS_INVALID_LABEL",
            Self::InvalidTtl => "DNS_INVALID_TTL",
            Self::HostLimit => "DNS_HOST_LIMIT",
            Self::MissingHostAddress => "DNS_HOST_REQUIRES_ADDRESS",
            Self::HostCollision => "DNS_HOST_COLLISION",
            Self::ServiceLimit => "DNS_SERVICE_LIMIT",
            Self::InvalidServiceEndpoint => "DNS_INVALID_SERVICE_ENDPOINT",
            Self::ServiceCollision => "DNS_SERVICE_COLLISION",
            Self::AliasLimit => "DNS_ALIAS_LIMIT",
            Self::AliasCollision => "DNS_ALIAS_COLLISION",
            Self::AliasCycle => "DNS_ALIAS_CYCLE",
        }
    }
}

const HEADER_LEN: usize = 12;
const MAX_NAME_LEN: usize = 255;
const UDP_PAYLOAD: usize = 512;
const MAX_UDP_PAYLOAD: usize = 1232;
const MAX_TCP_PAYLOAD: usize = 4096;
const MAX_TCP_RESPONSE: usize = u16::MAX as usize;
const MAX_TCP_CLIENTS: usize = 32;
const TCP_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(5);
const TCP_ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

const IN: u16 = 1;
const A: u16 = 1;
const CNAME: u16 = 5;
const PTR: u16 = 12;
const AAAA: u16 = 28;
const SRV: u16 = 33;
const OPT: u16 = 41;
const ANY: u16 = 255;
const QR: u16 = 0x8000;
const OPCODE: u16 = 0x7800;
const AA: u16 = 0x0400;
const TC: u16 = 0x0200;
const RD: u16 = 0x0100;
const RA: u16 = 0x0080;
const Z: u16 = 0x0040;
const RCODE: u16 = 0x000f;

/// An assigned service address pair. Supply only VIPs that publication actually binds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServiceVip {
    pub ipv4: Ipv4Addr,
    pub ipv6: Ipv6Addr,
}

impl ServiceVip {
    pub fn from_id(id: &[u8; 16]) -> Self {
        Self {
            ipv4: vip4(id),
            ipv6: vip6(id),
        }
    }
}

/// Namespace key for a bare service label: the first 16 bytes of
/// SHA-256(`bee-magic-dns-namespace-v1\0` || ASCII-lowercase(name)).
pub fn service_namespace_from_name(name: &str) -> [u8; 16] {
    let mut hash = Sha256::new();
    hash.update(b"bee-magic-dns-namespace-v1\0");
    for chunk in name.as_bytes().chunks(63) {
        let mut lower = [0; 63];
        lower[..chunk.len()].copy_from_slice(chunk);
        lower.make_ascii_lowercase();
        hash.update(&lower[..chunk.len()]);
    }
    let digest: [u8; 32] = hash.finalize().into();
    let mut key = [0; 16];
    key.copy_from_slice(&digest[..16]);
    key
}

/// Derives the registry addresses for a service label, without allocating or binding them.
pub fn derive_service_vip(network: NetworkId, owner_public: &[u8; 32], name: &str) -> ServiceVip {
    ServiceVip::from_id(&service_id(
        network,
        owner_public,
        &service_namespace_from_name(name),
    ))
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Name(Vec<u8>);

impl Name {
    fn domain(domain: &str) -> Result<Self, ZoneError> {
        let domain = domain.strip_suffix('.').unwrap_or(domain);
        if domain.len() > MAX_NAME_LEN - 2 {
            return Err(ZoneError::NameTooLong);
        }
        let mut wire = Vec::with_capacity(domain.len() + 2);
        for label in domain.split('.') {
            Self::append_label(&mut wire, label)?;
        }
        wire.push(0);
        Ok(Self(wire))
    }

    fn child(&self, label: &str) -> Result<Self, ZoneError> {
        if label.len().saturating_add(1 + self.0.len()) > MAX_NAME_LEN {
            return Err(ZoneError::NameTooLong);
        }
        let mut wire = Vec::with_capacity(label.len() + 1 + self.0.len());
        Self::append_label(&mut wire, label)?;
        wire.extend_from_slice(&self.0);
        Ok(Self(wire))
    }

    fn append_label(wire: &mut Vec<u8>, label: &str) -> Result<(), ZoneError> {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(ZoneError::InvalidLabel);
        }
        wire.push(label.len() as u8);
        wire.extend(label.bytes().map(|b| b.to_ascii_lowercase()));
        Ok(())
    }

    fn is_within(&self, parent: &Self) -> bool {
        let mut name = self.0.as_slice();
        while name.len() > parent.0.len() {
            name = &name[usize::from(name[0]) + 1..];
        }
        name == parent.0
    }
}

struct Host {
    canonical: Name,
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
}

struct Service {
    canonical: Name,
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
    port: u16,
    priority: u16,
    weight: u16,
}

#[derive(Clone, Copy)]
enum Owner {
    Host(usize),
    Service(usize),
}

/// A bounded snapshot. Build it off the query path and publish it as a unit.
/// Configured names use ASCII letters, digits and interior hyphens. Only reverse
/// owners for assigned node addresses are served; Bee does not claim all of ARPA.
pub struct DnsZone {
    domain: Name,
    service_domain: Option<Name>,
    ttl: u32,
    hosts: Vec<Host>,
    services: Vec<Service>,
    forward: BTreeMap<Name, Owner>,
    aliases: BTreeMap<Name, Name>,
    reverse: BTreeMap<Name, usize>,
}

impl Default for DnsZone {
    fn default() -> Self {
        Self::empty(Name(b"\x03bee\0".to_vec()), DEFAULT_TTL)
    }
}

impl DnsZone {
    /// Creates an empty zone. `domain` may have a trailing dot; `ttl` is in seconds
    /// and must fit in the 31 bits allowed by RFC 2181.
    pub fn new(domain: &str, ttl: u32) -> Result<Self, ZoneError> {
        if ttl > i32::MAX as u32 {
            return Err(ZoneError::InvalidTtl);
        }
        Ok(Self::empty(Name::domain(domain)?, ttl))
    }

    fn empty(domain: Name, ttl: u32) -> Self {
        Self {
            service_domain: domain.child("svc").ok(),
            domain,
            ttl,
            hosts: Vec::new(),
            services: Vec::new(),
            forward: BTreeMap::new(),
            aliases: BTreeMap::new(),
            reverse: BTreeMap::new(),
        }
    }

    /// Adds a node under its 8- and 16-digit ID prefixes and optional alias. PTR
    /// targets the alias or, if none is supplied, the 16-digit name. A collision
    /// on a name or address rejects the entire insertion without changing the zone.
    pub fn insert_node(
        &mut self,
        id: NodeId,
        alias: Option<&str>,
        ipv4: Option<Ipv4Addr>,
        ipv6: Option<Ipv6Addr>,
    ) -> Result<(), ZoneError> {
        if self.hosts.len() == MAX_ZONE_HOSTS {
            return Err(ZoneError::HostLimit);
        }
        if ipv4.is_none() && ipv6.is_none() {
            return Err(ZoneError::MissingHostAddress);
        }
        let prefix = format!("{:016x}", u64::from_be_bytes(id.as_chunks::<8>().0[0]));
        let short = self.domain.child(&prefix[..8])?;
        let long = self.domain.child(&prefix)?;
        let alias = alias.map(|alias| self.domain.child(alias)).transpose()?;
        let canonical = alias.clone().unwrap_or_else(|| long.clone());
        let names = [Some(short), Some(long), alias];
        let reverse = [
            ipv4.map(reverse_ipv4).transpose()?,
            ipv6.map(reverse_ipv6).transpose()?,
        ];
        if names
            .iter()
            .flatten()
            .any(|name| self.forward.contains_key(name) || self.aliases.contains_key(name))
            || reverse
                .iter()
                .flatten()
                .any(|name| self.reverse.contains_key(name) || self.aliases.contains_key(name))
        {
            return Err(ZoneError::HostCollision);
        }
        let index = self.hosts.len();
        self.hosts.push(Host {
            canonical,
            ipv4,
            ipv6,
        });
        self.forward.extend(
            names
                .into_iter()
                .flatten()
                .map(|name| (name, Owner::Host(index))),
        );
        self.reverse
            .extend(reverse.into_iter().flatten().map(|name| (name, index)));
        Ok(())
    }

    /// Publishes a service at `name.<domain>` and `name.svc.<domain>`. Its SRV
    /// records use the latter name as target and the supplied virtual port.
    /// Duplicate names or VIPs are rejected without changing the zone.
    pub fn insert_service(
        &mut self,
        name: &str,
        vip: ServiceVip,
        virtual_port: u16,
        priority: u16,
        weight: u16,
    ) -> Result<(), ZoneError> {
        self.insert_service_addresses(
            name,
            Some(vip.ipv4),
            Some(vip.ipv6),
            virtual_port,
            priority,
            weight,
        )
    }

    fn insert_service_addresses(
        &mut self,
        name: &str,
        ipv4: Option<Ipv4Addr>,
        ipv6: Option<Ipv6Addr>,
        virtual_port: u16,
        priority: u16,
        weight: u16,
    ) -> Result<(), ZoneError> {
        if self.services.len() == MAX_ZONE_SERVICES {
            return Err(ZoneError::ServiceLimit);
        }
        if virtual_port == 0
            || (ipv4.is_none() && ipv6.is_none())
            || ipv4.is_some_and(|addr| !addr.octets().starts_with(&[198, 18]))
            || ipv6.is_some_and(|addr| {
                !addr
                    .octets()
                    .starts_with(&[0xfd, 0x6e, 0x6d, 0x36, 0, 0, 0, 0, 0, 0, 0, 0])
            })
        {
            return Err(ZoneError::InvalidServiceEndpoint);
        }
        let short = self.domain.child(name)?;
        let canonical = self
            .service_domain
            .as_ref()
            .ok_or(ZoneError::NameTooLong)?
            .child(name)?;
        if self.forward.contains_key(&short)
            || self.forward.contains_key(&canonical)
            || self.aliases.contains_key(&short)
            || self.aliases.contains_key(&canonical)
            || self
                .services
                .iter()
                .any(|s| (ipv4.is_some() && ipv4 == s.ipv4) || (ipv6.is_some() && ipv6 == s.ipv6))
        {
            return Err(ZoneError::ServiceCollision);
        }
        let index = self.services.len();
        self.forward.insert(short, Owner::Service(index));
        self.forward
            .insert(canonical.clone(), Owner::Service(index));
        self.services.push(Service {
            canonical,
            ipv4,
            ipv6,
            port: virtual_port,
            priority,
            weight,
        });
        Ok(())
    }

    /// 发布区内短名的 CNAME；目标可以暂时不存在，但不能形成循环。
    pub fn insert_alias(&mut self, name: &str, target: &str) -> Result<(), ZoneError> {
        let name = self.domain.child(name)?;
        let target = self.domain.child(target)?;
        if self.aliases.len() >= MAX_ZONE_ALIASES {
            return Err(ZoneError::AliasLimit);
        }
        if self.forward.contains_key(&name)
            || self.aliases.contains_key(&name)
            || self.reverse.contains_key(&name)
            || self.service_domain.as_ref() == Some(&name)
        {
            return Err(ZoneError::AliasCollision);
        }
        let mut next = &target;
        while let Some(target) = self.aliases.get(next) {
            if next == &name {
                return Err(ZoneError::AliasCycle);
            }
            next = target;
        }
        if next == &name {
            return Err(ZoneError::AliasCycle);
        }
        self.aliases.insert(name, target);
        Ok(())
    }

    fn lookup<'a>(&'a self, name: &Name, kind: u16) -> std::result::Result<Answer<'a>, Rcode> {
        let mut records = Vec::new();
        // 首条记录引用问题名，后续 owner 直接借用上一条 CNAME 的目标。
        let mut owner = None;
        while let Some(target) = self.aliases.get(owner.unwrap_or(name)) {
            records.push((owner, Rdata::Cname(target)));
            if kind == CNAME {
                return Ok(Answer {
                    records,
                    rcode: Rcode::NoError,
                });
            }
            owner = Some(target);
        }
        match self.lookup_records(owner.unwrap_or(name), kind) {
            Ok(final_records) => records.extend(
                final_records
                    .into_iter()
                    .flatten()
                    .map(|record| (owner, record)),
            ),
            // 目标不存在时仍返回已经过的别名链，NXDOMAIN 描述的是最终目标。
            Err(Rcode::NxDomain) => {
                return Ok(Answer {
                    records,
                    rcode: Rcode::NxDomain,
                });
            }
            Err(error) => return Err(error),
        }
        Ok(Answer {
            records,
            rcode: Rcode::NoError,
        })
    }

    fn lookup_records(
        &self,
        name: &Name,
        kind: u16,
    ) -> std::result::Result<[Option<Rdata<'_>>; 4], Rcode> {
        let forward = self.forward.get(name);
        let mut records = match forward {
            Some(Owner::Host(index)) => {
                let host = &self.hosts[*index];
                [
                    host.ipv4.map(Rdata::A),
                    host.ipv6.map(Rdata::Aaaa),
                    None,
                    None,
                ]
            }
            Some(Owner::Service(index)) => {
                let service = &self.services[*index];
                [
                    service.ipv4.map(Rdata::A),
                    service.ipv6.map(Rdata::Aaaa),
                    Some(Rdata::Srv(service)),
                    None,
                ]
            }
            None => [None; 4],
        };
        if let Some(index) = self.reverse.get(name) {
            // A forward owner can also be a reverse owner if the zone overlaps ARPA.
            records[3] = Some(Rdata::Ptr(&self.hosts[*index].canonical));
        } else if forward.is_none() {
            if !name.is_within(&self.domain) {
                return Err(Rcode::Refused);
            }
            if *name != self.domain
                && (self.services.is_empty() || self.service_domain.as_ref() != Some(name))
                // 反向记录只在 arpa 下；普通域的未命中不扫描反向索引。
                && !(name.0.ends_with(b"\x04arpa\0")
                    && self.reverse.keys().any(|owner| owner.is_within(name)))
            {
                return Err(Rcode::NxDomain);
            }
        }
        if kind != ANY {
            for record in &mut records {
                if record.as_ref().is_some_and(|data| data.kind() != kind) {
                    *record = None;
                }
            }
        }
        Ok(records)
    }
}

/// A member-only zone: at most one A and one AAAA per node, plus a PTR for every published
/// address. `members` must carry the same per-family choice the business data path makes, so a
/// family is present only when that address is confirmed. Nothing else is published here: no
/// service names, aliases, forwarding or recursion. A set that cannot be represented in full —
/// more than [`MAX_ZONE_HOSTS`] nodes, a duplicate name or address, or an invalid name —
/// produces an empty zone instead of a partial answer.
pub fn member_zone(
    domain: &str,
    ttl: u32,
    members: impl IntoIterator<Item = (NodeId, Option<Ipv4Addr>, Option<Ipv6Addr>)>,
) -> DnsZone {
    let empty = || DnsZone::new(domain, ttl).unwrap_or_default();
    let Ok(mut zone) = DnsZone::new(domain, ttl) else {
        return DnsZone::default();
    };
    for (id, ipv4, ipv6) in members {
        if ipv4.is_none() && ipv6.is_none() {
            continue;
        }
        if zone.insert_node(id, None, ipv4, ipv6).is_err() {
            return empty();
        }
    }
    zone
}

/// 地址过期和代理停用不一定改变治理版本，三者都要纳入发布条件。
#[derive(Default)]
pub(crate) struct DnsPublisher {
    published: Option<Publication>,
}

#[derive(PartialEq, Eq)]
struct Publication {
    head: bee_core::management::CommitId,
    addresses: Vec<bee_core::ipam::Entry>,
    services: Vec<([u8; 16], SocketAddr)>,
}

impl DnsPublisher {
    pub(crate) fn publish(
        &mut self,
        node: &crate::Node,
        server: &DnsServer,
        proxies: impl IntoIterator<Item = ([u8; 16], SocketAddr)>,
    ) {
        let Some((state, view)) = node
            .management_state()
            .zip(node.address_view())
            .filter(|_| node.management_ready() && !node.management_pending())
        else {
            if self.published.take().is_some() {
                server.update_zone(DnsZone::default());
            }
            return;
        };
        let next = Publication {
            head: state.head().1,
            addresses: view.entries,
            services: proxies
                .into_iter()
                .filter(|(id, _)| state.service_names().contains_key(id))
                .collect(),
        };
        if self.published.as_ref() == Some(&next) {
            return;
        }
        let domain = state.dns_domain().unwrap_or(DEFAULT_DOMAIN);
        let zone = next.zone(state, domain).unwrap_or_else(|error| {
            // 不发布半份记录，也不保留已撤销的旧地址。仅在发布内容变化时报告。
            super::output::emit_level(
                "warn",
                || serde_json::json!({"event":"dns_zone_rejected", "reason":error.code()}),
            );
            DnsZone::new(domain, DEFAULT_TTL).unwrap_or_default()
        });
        server.update_zone(zone);
        self.published = Some(next);
    }
}

impl Publication {
    fn zone(
        &self,
        state: &bee_core::management::State,
        domain: &str,
    ) -> Result<DnsZone, ZoneError> {
        let mut zone = DnsZone::new(domain, DEFAULT_TTL)?;
        // 一个节点同族有多个地址时，与数据面一致，选最小的已确认地址。
        let mut addresses: BTreeMap<NodeId, (Option<Ipv4Addr>, Option<Ipv6Addr>)> = BTreeMap::new();
        for entry in &self.addresses {
            let slot = addresses.entry(entry.node).or_default();
            match entry.address {
                std::net::IpAddr::V4(ip) => slot.0 = Some(slot.0.map_or(ip, |old| old.min(ip))),
                std::net::IpAddr::V6(ip) => slot.1 = Some(slot.1.map_or(ip, |old| old.min(ip))),
            }
        }
        for (id, (ipv4, ipv6)) in addresses {
            zone.insert_node(
                id,
                state.node_names().get(&id).map(String::as_str),
                ipv4,
                ipv6,
            )?;
        }
        for (id, listen) in &self.services {
            let name = &state.service_names()[id];
            let (ipv4, ipv6) = match listen.ip() {
                std::net::IpAddr::V4(ip) => (Some(ip), None),
                std::net::IpAddr::V6(ip) => (None, Some(ip)),
            };
            zone.insert_service_addresses(name, ipv4, ipv6, listen.port(), 0, 0)?;
        }
        for (name, target) in state.dns_aliases() {
            zone.insert_alias(name, target)?;
        }
        Ok(zone)
    }
}
fn reverse_ipv4(address: Ipv4Addr) -> Result<Name, ZoneError> {
    let [a, b, c, d] = address.octets();
    Name::domain(&format!("{d}.{c}.{b}.{a}.in-addr.arpa"))
}

fn reverse_ipv6(address: Ipv6Addr) -> Result<Name, ZoneError> {
    use std::fmt::Write as _;

    let mut domain = String::with_capacity(72);
    for byte in address.octets().into_iter().rev() {
        let _ = write!(domain, "{:x}.{:x}.", byte & 15, byte >> 4);
    }
    domain.push_str("ip6.arpa");
    Name::domain(&domain)
}

/// Cloneable publication handle. Query processing retains one immutable snapshot;
/// the lock only covers cloning or replacing the shared pointer.
#[derive(Clone)]
pub struct DnsHandle {
    local_addr: SocketAddr,
    zone: Arc<RwLock<Arc<DnsZone>>>,
}

impl DnsHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn update_zone(&self, zone: DnsZone) {
        let zone = Arc::new(zone);
        let old = {
            let mut current = self.zone.write().unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut *current, zone)
        };
        drop(old);
    }

    fn snapshot(&self) -> Arc<DnsZone> {
        Arc::clone(&self.zone.read().unwrap_or_else(|e| e.into_inner()))
    }
}

/// Owns the UDP and TCP listeners on the same address and port. Dropping this
/// owner signals shutdown; call `shutdown` to wait until the sockets are closed.
pub struct DnsServer {
    handle: DnsHandle,
    stop: oneshot::Sender<()>,
    task: JoinHandle<io::Result<()>>,
}

impl DnsServer {
    pub async fn bind(addr: SocketAddr, zone: DnsZone) -> io::Result<Self> {
        const DYNAMIC_BIND_ATTEMPTS: usize = 8;

        for attempt in 1..=DYNAMIC_BIND_ATTEMPTS {
            let tcp = TcpListener::bind(addr).await?;
            let local_addr = tcp.local_addr()?;
            match UdpSocket::bind(local_addr).await {
                Ok(udp) => return Self::start(tcp, udp, zone),
                Err(err) if addr.port() == 0 && err.kind() == io::ErrorKind::AddrInUse => {
                    if attempt == DYNAMIC_BIND_ATTEMPTS {
                        return Err(io::Error::new(
                            err.kind(),
                            format!(
                                "DNS dynamic port binding failed after {attempt} attempts: {err}"
                            ),
                        ));
                    }
                }
                Err(err) => return Err(err),
            }
        }
        unreachable!("dynamic bind attempt count is nonzero")
    }

    fn start(tcp: TcpListener, udp: UdpSocket, zone: DnsZone) -> io::Result<Self> {
        let local_addr = tcp.local_addr()?;
        if udp.local_addr()? != local_addr {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS_LISTEN_MISMATCH",
            ));
        }
        let handle = DnsHandle {
            local_addr,
            zone: Arc::new(RwLock::new(Arc::new(zone))),
        };
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(run(udp, tcp, handle.clone(), stopped));
        Ok(Self { handle, stop, task })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.handle.local_addr()
    }

    pub fn handle(&self) -> DnsHandle {
        self.handle.clone()
    }

    pub fn update_zone(&self, zone: DnsZone) {
        self.handle.update_zone(zone);
    }

    /// Stops accepting work, cancels any pending TCP exchanges and waits for all
    /// responder tasks to exit.
    pub async fn shutdown(self) -> io::Result<()> {
        let _ = self.stop.send(());
        self.task.await.map_err(io::Error::other)?
    }
}

async fn run(
    udp: UdpSocket,
    tcp: TcpListener,
    handle: DnsHandle,
    mut stopped: oneshot::Receiver<()>,
) -> io::Result<()> {
    // One extra byte distinguishes an over-limit datagram from an exact fit.
    let mut packet = [0; MAX_UDP_PAYLOAD + 1];
    let mut clients = JoinSet::new();
    let mut accept_at = Instant::now();
    let result = loop {
        tokio::select! {
            _ = &mut stopped => break Ok(()),
            received = udp.recv_from(&mut packet) => {
                match received {
                    Ok((len, peer)) => {
                        if let Some(response) = reply_to_query(&handle.snapshot(), &packet[..len], Transport::Udp) {
                            // A backed-up socket must not delay other queries or shutdown.
                            let _ = udp.try_send_to(&response, peer);
                        }
                    }
                    Err(e) if matches!(e.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused) => {}
                    Err(e) => break Err(e),
                }
            }
            accepted = async {
                if accept_at > Instant::now() {
                    sleep_until(accept_at).await;
                }
                tcp.accept().await
            }, if clients.len() < MAX_TCP_CLIENTS => {
                match accepted {
                    Ok((stream, _)) => { clients.spawn(serve_tcp(stream, handle.clone())); }
                    Err(_) => accept_at = Instant::now() + TCP_ACCEPT_BACKOFF,
                }
            }
            _ = clients.join_next(), if !clients.is_empty() => {}
        }
    };
    clients.shutdown().await;
    result
}

async fn serve_tcp(stream: TcpStream, handle: DnsHandle) {
    let mut packet = [0; MAX_TCP_PAYLOAD];
    // Bound each complete read/write exchange, not each individual byte read.
    while let Ok(Ok(())) = timeout(TCP_EXCHANGE_TIMEOUT, async {
        let mut length = [0; 2];
        read_exact(&stream, &mut length).await?;
        let length = usize::from(u16::from_be_bytes(length));
        let packet = packet.get_mut(..length).ok_or(io::ErrorKind::InvalidData)?;
        read_exact(&stream, packet).await?;
        let response = reply_to_query(&handle.snapshot(), packet, Transport::Tcp)
            .ok_or(io::ErrorKind::InvalidData)?;
        write_all(&stream, &(response.len() as u16).to_be_bytes()).await?;
        write_all(&stream, &response).await
    })
    .await
    {}
}

// Use Tokio's readiness APIs to avoid enabling its optional I/O utility dependencies.
async fn read_exact(stream: &TcpStream, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        stream.readable().await?;
        match stream.try_read(buf) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

async fn write_all(stream: &TcpStream, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        stream.writable().await?;
        match stream.try_write(buf) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => buf = &buf[n..],
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Transport {
    Udp,
    Tcp,
}

#[derive(Clone, Copy)]
enum Rcode {
    NoError = 0,
    FormErr = 1,
    NxDomain = 3,
    NotImp = 4,
    Refused = 5,
    BadVers = 16,
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let bytes = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(bytes)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }

    fn name(&mut self) -> Option<Name> {
        let mut name = Vec::new();
        let mut pos = self.pos;
        let mut ceiling = self.bytes.len();
        let mut segment = pos;
        let mut end = None;
        loop {
            let len = *self.bytes.get(..ceiling)?.get(pos)?;
            pos += 1;
            match len {
                0 => {
                    name.push(0);
                    self.pos = end.unwrap_or(pos);
                    return Some(Name(name));
                }
                1..=63 => {
                    let next = pos + usize::from(len);
                    if name.len() + 1 + usize::from(len) >= MAX_NAME_LEN {
                        return None;
                    }
                    name.push(len);
                    name.extend_from_slice(self.bytes.get(..ceiling)?.get(pos..next)?);
                    pos = next;
                }
                0xc0..=0xff => {
                    let low = *self.bytes.get(..ceiling)?.get(pos)?;
                    let target = (usize::from(len & 0x3f) << 8) | usize::from(low);
                    // RFC 1035 pointers refer to a prior occurrence. Each new
                    // segment must end before this one starts, excluding cycles,
                    // header offsets, forward pointers and overlapping encodings.
                    if !(HEADER_LEN..segment).contains(&target) {
                        return None;
                    }
                    end.get_or_insert(pos + 1);
                    ceiling = segment;
                    segment = target;
                    pos = target;
                }
                _ => return None,
            }
        }
    }

    fn done(&self) -> bool {
        self.pos == self.bytes.len()
    }
}

struct Question {
    name: Name,
    kind: u16,
    class: u16,
}

struct Edns {
    payload: usize,
    version: u8,
}

fn parse_query(packet: &[u8]) -> Option<(Question, Option<Edns>)> {
    let mut cur = Cursor {
        bytes: packet,
        pos: 4,
    };
    if cur.u16()? != 1 || cur.u16()? != 0 || cur.u16()? != 0 {
        return None;
    }
    let additional = cur.u16()?;
    // A standard QUERY has one question (RFC 9619). There is no earlier name
    // in this packet that its QNAME can legally reference.
    let question = Question {
        name: cur.name()?,
        kind: cur.u16()?,
        class: cur.u16()?,
    };
    let edns = match additional {
        0 => None,
        1 => Some(parse_edns(&mut cur)?),
        _ => return None,
    };
    cur.done().then_some((question, edns))
}

fn parse_edns(cur: &mut Cursor<'_>) -> Option<Edns> {
    if cur.take(1)? != [0] || cur.u16()? != OPT {
        return None;
    }
    let payload = usize::from(cur.u16()?).clamp(UDP_PAYLOAD, MAX_UDP_PAYLOAD);
    let control = cur.u32()?;
    let len = usize::from(cur.u16()?);
    let mut options = Cursor {
        bytes: cur.take(len)?,
        pos: 0,
    };
    while !options.done() {
        options.u16()?; // Unknown options are ignored after their framing is checked.
        let len = usize::from(options.u16()?);
        options.take(len)?;
    }
    Some(Edns {
        payload,
        version: (control >> 16) as u8,
    })
}

struct Answer<'a> {
    records: Vec<(Option<&'a Name>, Rdata<'a>)>,
    rcode: Rcode,
}

#[derive(Clone, Copy)]
enum Rdata<'a> {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ptr(&'a Name),
    Cname(&'a Name),
    Srv(&'a Service),
}

impl Rdata<'_> {
    fn kind(self) -> u16 {
        match self {
            Self::A(_) => A,
            Self::Aaaa(_) => AAAA,
            Self::Ptr(_) => PTR,
            Self::Cname(_) => CNAME,
            Self::Srv(_) => SRV,
        }
    }

    fn len(self, compress: bool) -> usize {
        match self {
            Self::A(_) => 4,
            Self::Aaaa(_) => 16,
            Self::Ptr(name) => name.0.len(),
            Self::Cname(name) if compress => usize::from(name.0[0]) + 3,
            Self::Cname(name) => name.0.len(),
            Self::Srv(service) => 6 + service.canonical.0.len(),
        }
    }

    fn append(self, out: &mut Vec<u8>, ttl: u32, owner: Option<&Name>, suffix: Option<u16>) {
        if let Some(owner) = owner {
            append_child(out, owner, suffix);
        } else {
            out.extend_from_slice(&[0xc0, HEADER_LEN as u8]);
        }
        out.extend_from_slice(&self.kind().to_be_bytes());
        out.extend_from_slice(&IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(self.len(suffix.is_some()) as u16).to_be_bytes());
        match self {
            Self::A(addr) => out.extend_from_slice(&addr.octets()),
            Self::Aaaa(addr) => out.extend_from_slice(&addr.octets()),
            Self::Ptr(name) => out.extend_from_slice(&name.0),
            Self::Cname(name) => append_child(out, name, suffix),
            Self::Srv(service) => {
                out.extend_from_slice(&service.priority.to_be_bytes());
                out.extend_from_slice(&service.weight.to_be_bytes());
                out.extend_from_slice(&service.port.to_be_bytes());
                // RFC 2782 forbids compression of the target name.
                out.extend_from_slice(&service.canonical.0);
            }
        }
    }
}

// 别名和它的目标均为同一权威区的直接子名称，可复用问题中的区名后缀。
fn append_child(out: &mut Vec<u8>, name: &Name, suffix: Option<u16>) {
    if let Some(suffix) = suffix {
        let label_end = usize::from(name.0[0]) + 1;
        out.extend_from_slice(&name.0[..label_end]);
        out.extend_from_slice(&(0xc000 | suffix).to_be_bytes());
    } else {
        out.extend_from_slice(&name.0);
    }
}

fn reply_to_query(zone: &DnsZone, packet: &[u8], transport: Transport) -> Option<Vec<u8>> {
    if packet
        .get(2)
        .is_some_and(|flags| *flags & (QR >> 8) as u8 != 0)
    {
        return None;
    }
    reply(zone, packet, transport)
}

fn reply(zone: &DnsZone, packet: &[u8], transport: Transport) -> Option<Vec<u8>> {
    let id = packet.first_chunk::<2>()?;
    let request_flags = packet
        .get(2..4)
        .and_then(|flags| flags.try_into().ok())
        .map_or(0, u16::from_be_bytes);
    let mut flags = QR | AA | (request_flags & (OPCODE | RD));
    let max_request = match transport {
        Transport::Udp => MAX_UDP_PAYLOAD,
        Transport::Tcp => MAX_TCP_PAYLOAD,
    };
    let parsed = if !(HEADER_LEN..=max_request).contains(&packet.len()) {
        Err(Rcode::FormErr)
    } else if request_flags & (QR | OPCODE) != 0 {
        Err(Rcode::NotImp)
    } else if request_flags & (TC | RA | Z | RCODE) != 0 {
        Err(Rcode::FormErr)
    } else {
        parse_query(packet).ok_or(Rcode::FormErr)
    };

    let mut out = vec![0; HEADER_LEN];
    out[..2].copy_from_slice(id);
    let rcode = match parsed {
        Ok((question, edns)) => {
            let udp_budget = edns.as_ref().map_or(UDP_PAYLOAD, |opt| opt.payload);
            let limit = match transport {
                Transport::Udp => udp_budget,
                Transport::Tcp => MAX_TCP_RESPONSE,
            };
            // The advertised size bounds responses. For requests, EDNS clients may
            // send up to our own advertised maximum, regardless of their receive size.
            if matches!(transport, Transport::Udp) && edns.is_none() && packet.len() > UDP_PAYLOAD {
                Rcode::FormErr
            } else {
                // Echo the expanded original case and compare canonical wire names.
                out[5] = 1;
                out.extend_from_slice(&question.name.0);
                out.extend_from_slice(&question.kind.to_be_bytes());
                out.extend_from_slice(&question.class.to_be_bytes());
                let suffix_offset = (HEADER_LEN + usize::from(question.name.0[0]) + 1) as u16;
                let result = if edns.as_ref().is_some_and(|opt| opt.version != 0) {
                    Err(Rcode::BadVers)
                } else if question.class != IN {
                    Err(Rcode::Refused)
                } else {
                    let mut name = question.name;
                    // Label lengths are 0..=63, so only label bytes can change.
                    name.0.make_ascii_lowercase();
                    zone.lookup(&name, question.kind)
                };
                let rcode = match result {
                    Ok(Answer { records, rcode }) => {
                        let opt_size = if edns.is_some() { 11 } else { 0 };
                        let size = |compress: bool| {
                            records
                                .iter()
                                .map(|(owner, data)| {
                                    let owner_len = owner.as_ref().map_or(2, |name| {
                                        if compress {
                                            usize::from(name.0[0]) + 3
                                        } else {
                                            name.0.len()
                                        }
                                    });
                                    10 + owner_len + data.len(compress)
                                })
                                .sum::<usize>()
                        };
                        // 大型 TCP 链按问题中的区名压缩，避免合法链超过 16 位报文长度。
                        let suffix = (matches!(transport, Transport::Tcp)
                            && out.len() + size(false) + opt_size > limit
                            && records
                                .first()
                                .is_some_and(|(_, data)| matches!(data, Rdata::Cname(_))))
                        .then_some(suffix_offset);
                        if out.len() + size(suffix.is_some()) + opt_size <= limit {
                            for (owner, data) in records {
                                data.append(&mut out, zone.ttl, owner, suffix);
                                let count = u16::from_be_bytes([out[6], out[7]]) + 1;
                                out[6..8].copy_from_slice(&count.to_be_bytes());
                            }
                        } else {
                            flags |= TC; // Never split an answer set across datagrams.
                        }
                        rcode
                    }
                    Err(rcode) => rcode,
                };
                if edns.is_some() {
                    out[11] = 1;
                    out.extend_from_slice(&[0, 0, OPT as u8]);
                    out.extend_from_slice(&(MAX_UDP_PAYLOAD as u16).to_be_bytes());
                    out.extend_from_slice(&[(rcode as u8) >> 4, 0, 0, 0, 0, 0]);
                }
                rcode
            }
        }
        Err(rcode) => rcode,
    };
    flags |= (rcode as u16) & RCODE;
    out[2..4].copy_from_slice(&flags.to_be_bytes());
    Some(out)
}

#[cfg(test)]
mod tests;
