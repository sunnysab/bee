//! Prepared Native UDP transport. The Node scope and fixture gates remain closed.
use super::{
    MAX_DESCRIPTION, MemberFence, Policy, Request, Response, Token, UPNP_LEASE_SECS,
    UpnpRequestView,
};
use crate::permit::HostPermit;
use bee_core::native::{ConnectionLease, MappingProtocol, Protocol as Transport};
use portmapper::controlled::{
    self, HttpRequest, InspectError, IoFuture, Method, NatPmpRequestView, NatPmpResponseView,
    PcpRequestView, PcpResponseView, Protocol, Purpose, SoapMessage, http_with_io,
};
use portmapper::{BindingState, Config, GatewayBinding};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::pin::Pin;
use std::sync::{
    Arc, Mutex, MutexGuard, Weak,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

/// One IGD HTTP exchange must finish inside the same order of magnitude as a mapping attempt.
const HTTP_TIMEOUT_SECS: u64 = 5;
/// One cleanup request stays inside the SDK's whole-release budget.
const UPNP_CLEANUP_SECS: u64 = 2;
/// Same-scope ownership proof freshness: a gate for grant and delete, not the ownership window.
const UPNP_PROOF_TTL: Duration = Duration::from_secs(5);
/// Minted-attempt registry capacity; exhaustion delays minting and heals on every prune.
const HTTP_SCOPE_CAP: usize = 32;
/// Parsed SOAP faults that refuse this attempt instead of leaving its result unknown.
const SOAP_REFUSALS: [u16; 6] = [605, 606, 718, 724, 725, 728];
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;

fn deny(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}
fn core_error(error: bee_core::Error) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, error)
}

/// One consumed datagram. The rejected variant keeps the consumed-but-unpaid case apart from a
/// plain socket error, so only the caller whose capability the budget refused retires anything.
enum Received {
    /// Charged once at the real datagram length; `source` is decoded when the address fits.
    Charged {
        read: usize,
        source: Option<SocketAddrV4>,
    },
    /// The packet is already consumed; the shared budget refused this one attempt.
    Rejected(bee_core::Error),
}

// The outer adapter must establish HostPermit, FD, member, binding and peer authority first.
fn receive(
    permit: &bee_core::native::NativePermit,
    socket: &UdpSocket,
    bytes: &mut [u8],
) -> io::Result<Received> {
    permit.check().map_err(core_error)?;
    // SAFETY: zero initializes writable sockaddr_in storage for recvfrom.
    let mut address: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of_val(&address) as libc::socklen_t;
    // SAFETY: socket is owned and both writable buffers have their stated lengths.
    let read = unsafe {
        libc::recvfrom(
            socket.as_raw_fd(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
            libc::MSG_TRUNC,
            std::ptr::from_mut(&mut address).cast(),
            &mut length,
        )
    };
    if read < 0 {
        return Err(io::Error::last_os_error());
    }
    let read = read as usize;
    // Exactly one charge per consumed datagram, at the length the kernel reported.
    if let Err(error) = permit.charge_datagram(read) {
        return Ok(Received::Rejected(error));
    }
    let source = (length as usize == std::mem::size_of_val(&address)
        && address.sin_family == libc::AF_INET as libc::sa_family_t)
        .then(|| {
            SocketAddrV4::new(
                Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()),
                u16::from_be(address.sin_port),
            )
        });
    Ok(Received::Charged { read, source })
}
// Quota exhaustion is local to an I/O owner; other capability failures remain shared revocations.
fn reject_budget(
    permit: &bee_core::native::NativePermit,
    failed: &AtomicBool,
    error: bee_core::Error,
) -> io::Error {
    if matches!(
        &error,
        bee_core::Error::Transport(bee_core::TransportError::NativeRateLimited)
    ) {
        failed.store(true, Ordering::Release);
    } else {
        permit.close();
    }
    core_error(error)
}

// Callers serialize this socket's failure marker and I/O under the factory state lock.
fn receive_scoped(
    permit: &bee_core::native::NativePermit,
    socket: &UdpSocket,
    failed: &AtomicBool,
    bytes: &mut [u8],
) -> io::Result<(usize, Option<SocketAddrV4>)> {
    if failed.load(Ordering::Acquire) {
        return Err(deny("NATIVE_MAPPING_SOCKET_EXHAUSTED"));
    }
    match receive(permit, socket, bytes)? {
        Received::Charged { read, source } => Ok((read, source)),
        Received::Rejected(error) => Err(reject_budget(permit, failed, error)),
    }
}
fn checked_request(protocol: Protocol, bytes: &[u8]) -> io::Result<Request> {
    match protocol {
        Protocol::Pcp => controlled::pcp_request(bytes).map(Request::Pcp),
        Protocol::NatPmp => controlled::nat_pmp_request(bytes).map(Request::Pmp),
        // An SSDP search is discovery only: it owns no mapping, so it carries no record.
        Protocol::UpnpSsdp => return Ok(Request::Upnp(UpnpRequestView::Search)),
    }
    .map_err(|_| deny("NATIVE_MAPPING_WIRE_DENIED"))
}
/// Points the SSDP socket at the mapping interface and keeps the search on this host.
///
/// A search leaves from the declared mesh address toward the ssdp group. Without these options
/// the kernel picks an unrelated interface, or refuses the multicast send outright.
fn ssdp_multicast(socket: &UdpSocket, source: Ipv4Addr) -> io::Result<()> {
    let option = |name: libc::c_int, value: libc::c_int| {
        // SAFETY: the fd is owned and the option value has the size passed alongside it.
        unsafe {
            let value = value as libc::c_int;
            libc::setsockopt(
                std::os::fd::AsRawFd::as_raw_fd(socket),
                libc::IPPROTO_IP,
                name,
                std::ptr::from_ref(&value).cast(),
                std::mem::size_of_val(&value) as libc::socklen_t,
            )
        }
    };
    let interface = u32::from_ne_bytes(source.octets());
    // SAFETY: the fd is owned and the address buffer is a live in_addr-sized value.
    if unsafe {
        libc::setsockopt(
            std::os::fd::AsRawFd::as_raw_fd(socket),
            libc::IPPROTO_IP,
            libc::IP_MULTICAST_IF,
            std::ptr::from_ref(&interface).cast(),
            std::mem::size_of_val(&interface) as libc::socklen_t,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    for (name, value) in [(libc::IP_MULTICAST_LOOP, 1), (libc::IP_MULTICAST_TTL, 1)] {
        if option(name, value) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// One attempt's own Add facts; the proof target of a first creation.
#[derive(Clone, Debug)]
struct MapFacts {
    internal_port: u16,
    requested: Option<u16>,
    description: String,
}

/// The gateway entry a scan must reproduce before this host grants or deletes a mapping.
#[derive(Clone, Debug)]
struct Expect {
    description: String,
    internal_port: u16,
    internal_client: Ipv4Addr,
    external: u16,
}

/// Wire facts of one host-minted mapping scope. A tombstone before the Add carries no record.
#[derive(Clone, Debug)]
struct HttpAttempt {
    minted: Instant,
    expect: Option<Expect>,
    external_ip: Option<Ipv4Addr>,
    map: Option<MapFacts>,
    /// Granted port and the moment its Add response was processed.
    granted: Option<(u16, Instant)>,
    /// A same-scope scan proved this external port at this instant.
    proof: Option<(u16, Instant)>,
}

/// The tuple a scan has to reproduce, decoded from the host's own facts.
struct Owned<'a> {
    description: &'a str,
    internal_port: u16,
    internal_client: Ipv4Addr,
    external: u16,
}

/// The decoded fields of one `GetGenericPortMappingEntry` reply.
struct Entry {
    remote_host: String,
    external: u16,
    protocol: String,
    internal_port: u16,
    internal_client: String,
    enabled: bool,
    description: String,
}

/// The Add tuple this host accepts; anything else is a refusal, not a mapping request.
struct AddFacts {
    internal_port: u16,
    requested: Option<u16>,
    description: String,
}

impl HttpAttempt {
    fn expected_external(&self) -> Option<u16> {
        self.granted
            .map(|(port, _)| port)
            .or_else(|| self.expect.as_ref().map(|expect| expect.external))
    }

    /// The facts a scan must reproduce: the copied anchor, or this attempt's own Add body.
    fn ownership(&self, mesh: Ipv4Addr) -> Option<Owned<'_>> {
        let external = self.expected_external()?;
        if let Some(expect) = self.expect.as_ref() {
            return Some(Owned {
                description: &expect.description,
                internal_port: expect.internal_port,
                internal_client: expect.internal_client,
                external,
            });
        }
        let map = self.map.as_ref()?;
        Some(Owned {
            description: &map.description,
            internal_port: map.internal_port,
            internal_client: mesh,
            external,
        })
    }

    /// Whether a same-scope scan of exactly this port is fresh enough for a grant or delete gate.
    fn fresh_proof(&self, external: u16, now: Instant) -> bool {
        self.proof.is_some_and(|(port, at)| {
            port == external
                && now
                    .checked_duration_since(at)
                    .is_some_and(|age| age <= UPNP_PROOF_TTL)
        })
    }

    /// Writes a proof only when the scanned entry is exactly the owned tuple.
    fn observe(&mut self, entry: &Entry, mesh: Ipv4Addr, now: Instant) {
        let Some(owned) = self.ownership(mesh) else {
            return;
        };
        if entry.protocol != "UDP"
            || entry.internal_port != owned.internal_port
            || entry.internal_client != owned.internal_client.to_string()
            || !entry.enabled
            || !entry.remote_host.is_empty()
            || entry.description != owned.description
            || entry.external != owned.external
        {
            return;
        }
        self.proof = Some((entry.external, now));
    }
}

fn text<'a>(message: &'a SoapMessage, name: &str) -> Option<&'a str> {
    message.field(name).ok().flatten()
}

// Every field below comes from decoded XML text; a repeated argument makes the value unusable.
fn entry(message: &SoapMessage) -> Option<Entry> {
    let number = |name: &str| text(message, name)?.trim().parse::<u16>().ok();
    let enabled = match text(message, "NewEnabled")?.trim() {
        "1" => true,
        "0" => false,
        _ => return None,
    };
    Some(Entry {
        remote_host: text(message, "NewRemoteHost")
            .unwrap_or_default()
            .trim()
            .to_owned(),
        external: number("NewExternalPort")?,
        protocol: text(message, "NewProtocol")?.trim().to_owned(),
        internal_port: number("NewInternalPort")?,
        internal_client: text(message, "NewInternalClient")?.trim().to_owned(),
        enabled,
        description: text(message, "NewPortMappingDescription")
            .unwrap_or_default()
            .to_owned(),
    })
}

fn add_facts(message: &SoapMessage, mesh: SocketAddrV4) -> Option<AddFacts> {
    let field = |name: &str| text(message, name).map(str::trim);
    let internal_port = field("NewInternalPort")?.parse::<u16>().ok()?;
    let internal_client = field("NewInternalClient")?.parse::<Ipv4Addr>().ok()?;
    let lease = field("NewLeaseDuration")?.parse::<u32>().ok()?;
    let description = field("NewPortMappingDescription")?;
    let requested = match text(message, "NewExternalPort") {
        Some(value) => Some(value.trim().parse::<u16>().ok()?),
        None => None,
    };
    if internal_port != mesh.port()
        || internal_client != *mesh.ip()
        || field("NewProtocol")? != "UDP"
        // The controlled profile requests one fixed lease; a shorter one would let the host claim
        // ownership after the gateway's own entry is gone, so anything but 60s is refused.
        || lease != UPNP_LEASE_SECS
        || description.is_empty()
        || description.len() > MAX_DESCRIPTION
        || requested == Some(0)
    {
        return None;
    }
    Some(AddFacts {
        internal_port,
        requested,
        description: description.to_owned(),
    })
}

/// One scan request names exactly one entry index.
fn scan_index(message: &SoapMessage) -> bool {
    text(message, "NewPortMappingIndex").is_some_and(|value| value.trim().parse::<u16>().is_ok())
}

/// The checked delete tuple: UDP, a nonzero port, and an empty remote host when one appears.
fn delete_tuple(message: &SoapMessage) -> Option<u16> {
    if text(message, "NewProtocol")?.trim() != "UDP"
        || text(message, "NewRemoteHost").is_some_and(|host| !host.trim().is_empty())
    {
        return None;
    }
    text(message, "NewExternalPort")?
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
}

/// The action name after the `#` of the `Soapaction` header, as the SDK writes it.
fn action_header(headers: &[(String, String)]) -> Option<&str> {
    headers
        .iter()
        .find(|header| header.0.eq_ignore_ascii_case("soapaction"))
        .map(|(_, value)| {
            value
                .trim()
                .trim_matches('"')
                .rsplit('#')
                .next()
                .unwrap_or("")
        })
}

/// A tombstone may be minted only while the registry has room; prune restores room over time.
fn scope_room(minted: usize) -> bool {
    minted < HTTP_SCOPE_CAP
}

/// One absolute deadline covering the connect and every byte of one exchange.
/// The deadline budget of one permit: its remaining lease, or an unbounded one.
///
/// A declaration without `expires_at` never retires, so it bounds nothing and every other local
/// limit decides alone. `check()` is still the authority that refuses a closed permit.
fn permit_budget(permit: &crate::permit::HostPermit) -> bee_core::Result<Duration> {
    permit.check()?;
    Ok(permit.core().remaining()?.unwrap_or(Duration::MAX))
}

fn http_deadline(
    now: Instant,
    purpose: Purpose,
    budget: Duration,
    fence: Option<MemberFence>,
) -> Option<Instant> {
    let limit = match purpose {
        Purpose::Live => Duration::from_secs(HTTP_TIMEOUT_SECS),
        Purpose::Cleanup { .. } => Duration::from_secs(UPNP_CLEANUP_SECS),
    };
    let mut deadline = now.checked_add(limit.min(budget))?;
    if purpose == Purpose::Live {
        let fence = fence?;
        deadline = deadline.min(fence.deadline);
        if let Some(management_limit) = fence.management_deadline {
            deadline = deadline.min(management_limit);
        }
    }
    Some(deadline)
}

/// What one checked request may change once its response arrives.
#[derive(Clone, Copy)]
enum HttpPlan {
    /// Device description or SCPD: no scope, no record, no action.
    Discovery,
    Address {
        scope: u64,
    },
    Scan {
        scope: u64,
    },
    Add {
        scope: u64,
    },
    Delete {
        scope: u64,
    },
}

fn check_scope(purpose: Purpose, scope: Option<u64>) -> io::Result<()> {
    match (purpose, scope) {
        (Purpose::Live, None) => Ok(()),
        (Purpose::Cleanup { .. }, Some(scope)) if scope != 0 && scope != u64::MAX => Ok(()),
        _ => Err(deny("NATIVE_MAPPING_SCOPE_DENIED")),
    }
}

fn mapping_protocol(protocol: Protocol) -> io::Result<MappingProtocol> {
    match protocol {
        Protocol::Pcp => Ok(MappingProtocol::Pcp),
        Protocol::NatPmp => Ok(MappingProtocol::NatPmp),
        // Discovery speaks for the same authorization as the mapper it discovers.
        Protocol::UpnpSsdp => Ok(MappingProtocol::Upnp),
    }
}
fn cleanup_request(protocol: Protocol, purpose: Purpose, ip: Ipv4Addr) -> io::Result<Request> {
    let Purpose::Cleanup {
        internal_port,
        external_port,
        nonce,
    } = purpose
    else {
        return Err(deny("NATIVE_MAPPING_CLEANUP_DENIED"));
    };
    if internal_port == 0 || external_port == 0 {
        return Err(deny("NATIVE_MAPPING_CLEANUP_DENIED"));
    }
    match (protocol, nonce) {
        (Protocol::Pcp, Some(nonce)) => Ok(Request::Pcp(PcpRequestView::Map {
            client_ip: ip,
            nonce,
            internal_port,
            suggested_external_port: 0,
            suggested_external_ip: Ipv4Addr::UNSPECIFIED,
            lifetime: 0,
        })),
        (Protocol::NatPmp, None) => Ok(Request::Pmp(NatPmpRequestView::Map {
            internal_port,
            suggested_external_port: 0,
            lifetime: 0,
        })),
        _ => Err(deny("NATIVE_MAPPING_CLEANUP_DENIED")),
    }
}

fn management_current(ready: bool, version: u64, expected: u64) -> bool {
    expected != u64::MAX && ready && version == expected
}

fn management_allowed(
    view: &crate::ManagementView,
    member: MemberFence,
    node: bee_core::NodeId,
    version: u64,
) -> bool {
    let now = Instant::now();
    view.active()
        && member.current_at(now)
        && member.management_head == view.state.head()
        && view
            .state
            .connectivity_policy(&node, member.wall_at(now))
            .is_some_and(|policy| policy.mapping_allow)
        && management_current(
            view.ready.load(Ordering::Acquire),
            view.version.load(Ordering::Acquire),
            version,
        )
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Visible {
    token: Token,
    protocol: Protocol,
    external: SocketAddrV4,
}

impl Visible {
    fn matches_origin(
        self,
        scope: Option<u64>,
        protocol: Protocol,
        external: SocketAddrV4,
    ) -> bool {
        scope == Some(self.token.socket) && self.protocol == protocol && self.external == external
    }
}

fn unicast(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && ip != Ipv4Addr::BROADCAST
}

struct State {
    policy: Policy,
    visible: Option<Visible>,
    management_version: u64,
    management_high_water: u64,
    member: MemberFence,
    allowed: bool,
    binding: Option<watch::Receiver<BindingState>>,
    /// One allocator for datagram sockets and HTTP mapping scopes: a shared number would put two
    /// protocols' records on one `Record.token.socket` key.
    socket_serial: u64,
    operation_serial: u64,
    http_scopes: BTreeMap<u64, HttpAttempt>,
}
impl State {
    fn owns_fact(&self, fact: Visible, now: Instant) -> bool {
        self.visible == Some(fact) && self.confirmed_fact(fact, now)
    }

    fn show(&mut self, fact: Visible, now: Instant) -> bool {
        if !unicast(*fact.external.ip()) || !self.confirmed_fact(fact, now) {
            return false;
        }
        self.visible = Some(fact);
        true
    }

    fn confirmed_fact(&self, fact: Visible, now: Instant) -> bool {
        self.allowed
            && self.policy.current(fact.token, self.binding(), now)
            && self.policy.records.iter().any(|record| {
                record.token == fact.token
                    && !record.publication_withdrawn
                    && !record.superseded
                    && now < record.expires
                    && record.external == Some(fact.external.port())
                    && matches!(
                        (record.request, fact.protocol),
                        (Request::Pcp(_), Protocol::Pcp)
                            | (Request::Pmp(_), Protocol::NatPmp)
                            | (Request::Upnp(_), Protocol::UpnpSsdp)
                    )
            })
    }

    fn withdraw_owner(&mut self, scope: u64) {
        for record in &mut self.policy.records {
            if record.token.socket == scope {
                record.publication_withdrawn = true;
            }
        }
        if self.visible.is_some_and(|fact| fact.token.socket == scope) {
            self.visible = None;
        }
    }

    fn binding(&self) -> Option<(u64, bool)> {
        let receiver = self.binding.as_ref()?;
        if receiver.has_changed().is_err() {
            return None;
        }
        let value = *receiver.borrow();
        Some((value.revision, value.valid))
    }
    fn serial(&mut self, socket: bool) -> io::Result<u64> {
        let counter = if socket {
            &mut self.socket_serial
        } else {
            &mut self.operation_serial
        };
        match counter.checked_add(1).filter(|next| *next != u64::MAX) {
            Some(next) => {
                *counter = next;
                Ok(next)
            }
            None => {
                self.policy.poison();
                self.allowed = false;
                Err(deny("NATIVE_MAPPING_SERIAL_EXHAUSTED"))
            }
        }
    }
    /// Mints the private label of one mapping attempt from the same allocator the datagram
    /// sockets use, so an HTTP scope and a UDP socket number can never collide.
    fn mint(&mut self) -> io::Result<u64> {
        self.serial(true)
    }

    /// Drops expired attempt facts and their records; a minted tombstone lives one lease window.
    fn prune(&mut self, now: Instant) {
        let window = Duration::from_secs(u64::from(UPNP_LEASE_SECS));
        let expired = self
            .http_scopes
            .iter()
            .filter_map(|(scope, attempt)| {
                // Only this attempt's own UPnP record can extend its window; another protocol's
                // record on the same number says nothing about this attempt.
                let record = self.policy.records.iter().find(|record| {
                    matches!(record.request, Request::Upnp(_)) && record.token.socket == *scope
                });
                let deadline = match record {
                    Some(record) => record.expires.max(attempt.minted + window),
                    None => attempt.minted + window,
                };
                (now >= deadline).then_some(*scope)
            })
            .collect::<Vec<_>>();
        for scope in expired {
            self.http_scopes.remove(&scope);
            // Only this attempt's UPnP record goes with it; another protocol never shared the
            // number and must never lose its cleanup right to an HTTP scope expiry.
            self.policy.records.retain(|record| {
                !(matches!(record.request, Request::Upnp(_)) && record.token.socket == scope)
            });
        }
        self.policy.prune(now);
    }

    /// A confirmed record on `external` plus the attempt facts a scan must reproduce.
    ///
    /// The search deliberately ignores `Policy::epoch`: every re-authorization advances it while
    /// the records stay, so requiring the current epoch would leave a renewal without an anchor.
    /// An anchor grants no publication, cleanup, Observation or deadline.
    fn anchor(&self, external: u16, now: Instant) -> Option<Expect> {
        let binding = self.policy.binding?;
        let record = self.policy.records.iter().find(|record| {
            record.token.binding == binding
                && record.external == Some(external)
                && !record.superseded
                && !record.publication_withdrawn
                && now < record.expires
                && matches!(
                    record.request,
                    Request::Upnp(UpnpRequestView::Map { internal_port, .. })
                        if internal_port == self.policy.mesh_port
                )
        })?;
        let map = self.http_scopes.get(&record.token.socket)?.map.as_ref()?;
        Some(Expect {
            description: map.description.clone(),
            internal_port: map.internal_port,
            internal_client: self.policy.mesh_ip,
            external,
        })
    }
    /// Publishes a granted UPnP fact only after a fresh same-scope proof and the live revalidation.
    ///
    /// The 5s proof is a gate for this decision, not a condition that has to hold for the whole
    /// ownership window: the published fact lives until `record.expires`.
    fn publish(&mut self, scope: u64, purpose: Purpose, now: Instant) {
        if purpose != Purpose::Live {
            return;
        }
        let Some(attempt) = self.http_scopes.get(&scope) else {
            return;
        };
        let Some((granted, recorded)) = attempt.granted else {
            return;
        };
        let (Some(external_ip), Some(proof)) = (attempt.external_ip, attempt.proof) else {
            return;
        };
        // The proof must be fresh and later than the Add response it now confirms.
        if !attempt.fresh_proof(granted, now) || proof.1 < recorded {
            return;
        }
        if !self.policy.upnp_grant(scope, granted, now) {
            return;
        }
        let Some(token) = self
            .policy
            .records
            .iter()
            .find(|record| record.token.socket == scope && record.external == Some(granted))
            .map(|record| record.token)
        else {
            return;
        };
        self.show(
            Visible {
                token,
                protocol: Protocol::UpnpSsdp,
                external: SocketAddrV4::new(external_ip, granted),
            },
            now,
        );
    }
}

struct Inner {
    permit: HostPermit,
    binding: GatewayBinding,
    mesh: SocketAddrV4,
    observer: UdpSocket,
    device: CString,
    interface: u32,
    ready: Arc<AtomicBool>,
    version: Arc<AtomicU64>,
    state: Mutex<State>,
}
impl Inner {
    fn state(&self) -> io::Result<MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| deny("NATIVE_MAPPING_POISONED"))
    }
    fn management_current(&self, state: &mut State) -> bool {
        let ready = self.ready.load(Ordering::Acquire);
        let version = self.version.load(Ordering::Acquire);
        if version == u64::MAX || version < state.management_high_water {
            state.policy.poison();
            state.allowed = false;
            return false;
        }
        state.management_high_water = version;
        management_current(ready, version, state.management_version)
    }
    fn visible_current(&self, state: &mut State, fact: Visible) -> bool {
        if !state.owns_fact(fact, Instant::now())
            || !self.management_current(state)
            || self.observed_mesh().is_err()
        {
            return false;
        }
        state.owns_fact(fact, Instant::now()) && self.management_current(state)
    }

    fn target(&self) -> SocketAddr {
        SocketAddrV4::new(self.binding.gateway_addr, 5351).into()
    }
    /// The control destination for one protocol. The mapping protocols share the PCP/PMP port;
    /// an SSDP search goes to the discovery port on the same gateway.
    fn target_for(&self, protocol: Protocol) -> SocketAddr {
        match protocol {
            Protocol::UpnpSsdp => SocketAddrV4::new(self.binding.gateway_addr, 1900).into(),
            Protocol::Pcp | Protocol::NatPmp => self.target(),
        }
    }
    fn observed_mesh(&self) -> io::Result<()> {
        self.permit
            .check_socket_namespace(&self.observer)
            .map_err(core_error)?;
        let actual =
            super::super::check_udp_socket(&self.permit, &self.observer).map_err(core_error)?;
        if actual != SocketAddr::V4(self.mesh) {
            self.permit.close();
            return Err(deny("NATIVE_MAPPING_MESH_CHANGED"));
        }
        self.permit
            .core()
            .mapping_for_mesh(self.mesh)
            .map_err(core_error)?;
        Ok(())
    }
    fn socket(&self, socket: &UdpSocket, protocol: Protocol, connected: bool) -> io::Result<()> {
        self.observed_mesh()?;
        self.permit
            .check_socket_namespace(socket)
            .map_err(core_error)?;
        let target = self.target_for(protocol);
        self.permit
            .core()
            .check_mapping_target(mapping_protocol(protocol)?, Transport::Udp, target)
            .map_err(core_error)?;
        let local = socket.local_addr()?;
        // SAFETY: F_GETFL/F_GETFD inspect the live owned FD and have no pointer arguments.
        let flags = unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_GETFL) };
        let descriptor = unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_GETFD) };
        if local.ip() != std::net::IpAddr::V4(*self.mesh.ip())
            || local.port() == 0
            || flags < 0
            || flags & libc::O_NONBLOCK == 0
            || descriptor < 0
            || descriptor & libc::FD_CLOEXEC == 0
            // An SSDP search is sent to the group address from an unconnected socket, so the
            // connected-peer rule is a mapping-protocol fact only.
            || connected && protocol != Protocol::UpnpSsdp && socket.peer_addr()? != target
        {
            self.permit.close();
            return Err(deny("NATIVE_MAPPING_SOCKET_CHANGED"));
        }
        if let Err(error) =
            super::super::check_device(socket.as_raw_fd(), &self.device, self.interface)
        {
            self.permit.close();
            return Err(core_error(error));
        }
        Ok(())
    }

    /// Establishes the descriptor flags this attempt is verified against before it is used, so the
    /// later readback checks the host's own invariant instead of a library default.
    fn describe(&self, fd: RawFd) -> io::Result<()> {
        // SAFETY: F_GETFL/F_SETFL/F_SETFD take no pointer arguments and fd is owned.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0
            || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
            || unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Revalidates the TCP attempt boundary: permit, namespace, exact target, device, descriptor
    /// flags and the declared mesh address. The observer carries the `HostPermit` namespace
    /// verdict, and the actual TCP descriptor is compared against it by kernel cookie.
    fn http_boundary(&self, fd: RawFd, local: SocketAddr, target: SocketAddr) -> io::Result<()> {
        self.observed_mesh()?;
        // `observed_mesh` just proved this observer socket's namespace through `HostPermit`. The
        // actual TCP descriptor is compared with it and with a fresh socket, so a foreign or
        // unobservable descriptor cannot inherit that verdict.
        // SAFETY: fd is the live descriptor owned by the caller's socket for this call.
        if let Err(error) = bee_platform::udp::check_socket_namespace_fd(&self.observer, unsafe {
            BorrowedFd::borrow_raw(fd)
        }) {
            self.permit.close();
            return Err(core_error(error));
        }
        self.permit
            .core()
            .check_mapping_target(MappingProtocol::Upnp, Transport::Tcp, target)
            .map_err(core_error)?;
        // SAFETY: F_GETFL/F_GETFD inspect the live owned FD and have no pointer arguments.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        let descriptor = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if local.ip() != std::net::IpAddr::V4(*self.mesh.ip())
            || local.port() == 0
            || flags < 0
            || flags & libc::O_NONBLOCK == 0
            || descriptor < 0
            || descriptor & libc::FD_CLOEXEC == 0
        {
            self.permit.close();
            return Err(deny("NATIVE_MAPPING_SOCKET_CHANGED"));
        }
        if let Err(error) = super::super::check_device(fd, &self.device, self.interface) {
            self.permit.close();
            return Err(core_error(error));
        }
        Ok(())
    }
}

/// Non-owning reader of one exact, already confirmed mapping fact.
#[derive(Clone)]
pub(crate) struct MappingFence {
    inner: Weak<Inner>,
    fact: Visible,
}
impl MappingFence {
    pub(crate) fn deadline(&self) -> Option<Instant> {
        let inner = self.inner.upgrade()?;
        let mut state = inner.state().ok()?;
        if !inner.visible_current(&mut state, self.fact) {
            return None;
        }
        let record = state
            .policy
            .records
            .iter()
            .find(|record| record.token == self.fact.token)?;
        let deadline = record.expires.min(state.member.deadline);
        Some(
            state
                .member
                .management_deadline
                .map_or(deadline, |member| member.min(deadline)),
        )
    }

    pub(crate) fn current(&self) -> bool {
        self.deadline().is_some()
    }

    pub(crate) fn same_fact(&self, other: &Self) -> bool {
        Weak::ptr_eq(&self.inner, &other.inner) && self.fact == other.fact
    }
}

impl PartialEq for MappingFence {
    fn eq(&self, other: &Self) -> bool {
        self.same_fact(other)
    }
}
impl Eq for MappingFence {}
impl fmt::Debug for MappingFence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeMappingFence")
    }
}

/// The connection one descriptor was when its exchange started: the kernel socket identity, the
/// local tuple the connect produced, and the declared peer.
///
/// Only `capture` builds one, and it reads the facts instead of accepting them: a socket the kernel
/// does not already report as connected to `target` cannot produce an identity, so there is no bare
/// constructor and nothing to reuse across a swapped descriptor.
#[derive(Debug)]
struct StreamIdentity {
    cookie: u64,
    local: SocketAddr,
    target: SocketAddr,
}

impl StreamIdentity {
    /// Reads the identity of one already-connected descriptor.
    fn capture(stream: &tokio::net::TcpStream, target: SocketAddr) -> io::Result<Self> {
        if stream.peer_addr()? != target {
            return Err(deny("NATIVE_MAPPING_PEER_CHANGED"));
        }
        Ok(Self {
            cookie: bee_platform::udp::socket_cookie(stream.as_fd()).map_err(core_error)?,
            local: stream.local_addr()?,
            target,
        })
    }

    /// The exact local-tuple rule, kept whole so one really observed tuple can be judged alone.
    fn local_matches(&self, local: SocketAddr) -> bool {
        local == self.local
    }

    /// The descriptor and its local tuple must still be the ones `capture` read.
    fn unchanged(&self, stream: &tokio::net::TcpStream) -> io::Result<()> {
        if bee_platform::udp::socket_cookie(stream.as_fd()).map_err(core_error)? != self.cookie {
            return Err(deny("NATIVE_MAPPING_SOCKET_CHANGED"));
        }
        if !self.local_matches(stream.local_addr()?) {
            return Err(deny("NATIVE_MAPPING_LOCAL_CHANGED"));
        }
        Ok(())
    }

    /// Live I/O: the peer must still answer, and must still be the declared target.
    fn live(&self, stream: &tokio::net::TcpStream) -> io::Result<()> {
        self.unchanged(stream)?;
        if stream.peer_addr()? != self.target {
            return Err(deny("NATIVE_MAPPING_PEER_CHANGED"));
        }
        Ok(())
    }

    /// Completion, after the codec returned its whole body: a retired peer is the only extra state
    /// this accepts, and it never turns the connection back into a live one.
    fn completed(&self, stream: &tokio::net::TcpStream) -> io::Result<()> {
        self.unchanged(stream)?;
        match stream.peer_addr() {
            Ok(peer) if peer == self.target => Ok(()),
            // Both FINs settled, so the kernel drops the peer name of this closed connection.
            Err(error) if error.kind() == io::ErrorKind::NotConnected => Ok(()),
            Ok(_) => Err(deny("NATIVE_MAPPING_PEER_CHANGED")),
            Err(error) => Err(error),
        }
    }
}

/// One bounded, budgeted HTTP/1 stream. Every read and write revalidates the same attempt
/// boundary the connect used, so a swapped descriptor, device or peer ends the exchange.
struct HttpStream {
    inner: Arc<Inner>,
    stream: tokio::net::TcpStream,
    target: SocketAddr,
    identity: StreamIdentity,
    failed: AtomicBool,
}

impl HttpStream {
    fn boundary(&self) -> io::Result<()> {
        if self.failed.load(Ordering::Acquire) {
            return Err(deny("NATIVE_MAPPING_SOCKET_EXHAUSTED"));
        }
        self.inner.http_boundary(
            self.stream.as_raw_fd(),
            self.stream.local_addr()?,
            self.target,
        )
    }

    fn check(&self) -> io::Result<()> {
        self.boundary()?;
        if let Err(error) = self.identity.live(&self.stream) {
            self.inner.permit.close();
            return Err(error);
        }
        Ok(())
    }

    /// The one completion read: the codec already returned the whole body, so the connection may
    /// be retired by both FINs. Every live boundary check still runs first, and this is never a
    /// live stream again.
    fn check_completed(&self) -> io::Result<()> {
        self.boundary()?;
        if let Err(error) = self.identity.completed(&self.stream) {
            self.inner.permit.close();
            return Err(error);
        }
        Ok(())
    }
}

impl AsyncRead for HttpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            this.check()?;
            std::task::ready!(this.stream.poll_read_ready(cx))?;
            match this.stream.try_read(buffer.initialize_unfilled()) {
                Ok(read) => {
                    if let Err(error) = this.inner.permit.core().charge_bytes(read) {
                        return Poll::Ready(Err(reject_budget(
                            this.inner.permit.core(),
                            &this.failed,
                            error,
                        )));
                    }
                    buffer.advance(read);
                    return Poll::Ready(Ok(()));
                }
                // tokio's `try_read` goes through `registration().try_io`, which clears every
                // readiness bit it observed when the syscall returns `WouldBlock`; the next
                // `poll_read_ready` therefore waits instead of spinning. (`AsyncFd::try_io` needs a
                // manual `clear_ready`; this type never uses `AsyncFd`.)
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
    }
}

impl AsyncWrite for HttpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        loop {
            this.check()?;
            std::task::ready!(this.stream.poll_write_ready(cx))?;
            // Reserve the whole attempt before the single nonblocking syscall; the shared lock is
            // held across it, so nothing inside this closure may re-enter the permit.
            let result = this
                .inner
                .permit
                .core()
                .with_write_budget(bytes.len(), || this.stream.try_write(bytes));
            match result {
                Ok(Ok(written)) => return Poll::Ready(Ok(written)),
                // Same contract as the read side: `try_write` clears the observed readiness on
                // `WouldBlock`, so re-polling readiness is a real wait, not a busy loop.
                Ok(Err(error)) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Ok(Err(error)) => return Poll::Ready(Err(error)),
                Err(error) => {
                    return Poll::Ready(Err(reject_budget(
                        this.inner.permit.core(),
                        &this.failed,
                        error,
                    )));
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.failed.load(Ordering::Acquire) {
            Poll::Ready(Err(deny("NATIVE_MAPPING_SOCKET_EXHAUSTED")))
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check()?;
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}

/// A post-connect attempt that has not produced a decisive response yet. Dropping it (timeout,
/// IO error, cancelled future) keeps the record as `Attempted`, or removes it before any send.
struct AttemptGuard<'a> {
    inner: &'a Inner,
    scope: Option<u64>,
    settled: bool,
}

impl<'a> AttemptGuard<'a> {
    fn new(inner: &'a Inner, scope: Option<u64>) -> Self {
        Self {
            inner,
            scope,
            settled: false,
        }
    }

    fn settle(&mut self) {
        self.settled = true;
    }
}

impl Drop for AttemptGuard<'_> {
    fn drop(&mut self) {
        // A cancelled or failed exchange keeps the record as `Attempted`, or removes it before any
        // send; `settled` marks the paths that already decided the record's fate.
        if let (Some(scope), false) = (self.scope, self.settled)
            && let Ok(mut state) = self.inner.state()
        {
            state.policy.upnp_abandon(scope, Instant::now());
        }
    }
}

/// Private prepared adapter, not an independent permission or a public construction API.
pub(crate) struct Factory {
    inner: Arc<Inner>,
}
impl fmt::Debug for Factory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeMappingFactory")
    }
}
impl Factory {
    pub(crate) fn mapping_fence(
        &self,
        protocol: Option<portmapper::MappingProtocol>,
        external: SocketAddrV4,
        scope: Option<u64>,
    ) -> Option<MappingFence> {
        let protocol = match protocol? {
            portmapper::MappingProtocol::Pcp => Protocol::Pcp,
            portmapper::MappingProtocol::NatPmp => Protocol::NatPmp,
            // UPnP facts borrow the SSDP variant: a search itself never publishes anything.
            portmapper::MappingProtocol::Upnp => Protocol::UpnpSsdp,
        };
        let mut state = self.inner.state().ok()?;
        let fact = state.visible?;
        if !fact.matches_origin(scope, protocol, external)
            || !self.inner.visible_current(&mut state, fact)
        {
            return None;
        }
        Some(MappingFence {
            inner: Arc::downgrade(&self.inner),
            fact,
        })
    }

    pub(crate) fn prepare(
        permit: HostPermit,
        mesh: &UdpSocket,
        binding: &GatewayBinding,
        member: MemberFence,
        view: &crate::ManagementView,
    ) -> io::Result<(Arc<Self>, Config)> {
        let version = view.version.load(Ordering::Acquire);
        if !management_allowed(view, member, permit.local_node_id(), version) {
            return Err(deny("NATIVE_MAPPING_NOT_CURRENT"));
        }
        binding.validate().map_err(deny)?;
        permit.check_socket_namespace(mesh).map_err(core_error)?;
        let actual = super::super::check_udp_socket(&permit, mesh).map_err(core_error)?;
        let SocketAddr::V4(local) = actual else {
            return Err(deny("NATIVE_MAPPING_IPV4_REQUIRED"));
        };
        let grant = permit.core().mapping_for_mesh(local).map_err(core_error)?;
        let interface = super::super::interface(&permit, actual).map_err(core_error)?;
        if binding.local_addr != *local.ip()
            || binding.gateway_addr != grant.gateway
            || binding.interface != interface.name
            || !member.current_at(Instant::now())
        {
            return Err(deny("NATIVE_MAPPING_CONTEXT_DENIED"));
        }
        let config = Config {
            enable_pcp: grant.protocols.contains(&MappingProtocol::Pcp),
            enable_nat_pmp: grant.protocols.contains(&MappingProtocol::NatPmp),
            // The mapper is enabled only when the authorization names it, and every SSDP/HTTP
            // exchange still passes through the controlled factory below.
            enable_upnp: grant.protocols.contains(&MappingProtocol::Upnp),
            protocol: portmapper::Protocol::Udp,
        };
        let device = super::super::device_name(&interface.name).map_err(core_error)?;
        let index = interface.index;
        let observer = mesh.try_clone()?;
        let mut policy = Policy::new(*local.ip(), local.port());
        // Preserve the verified member floor without inventing a valid binding observation.
        policy.fence = Some(member);
        let factory = Self {
            inner: Arc::new(Inner {
                permit,
                binding: binding.clone(),
                mesh: local,
                observer,
                device,
                interface: index,
                ready: view.ready.clone(),
                version: view.version.clone(),
                state: Mutex::new(State {
                    policy,
                    visible: None,
                    management_version: version,
                    management_high_water: version,
                    member,
                    allowed: true,
                    binding: None,
                    socket_serial: 0,
                    operation_serial: 0,
                    http_scopes: BTreeMap::new(),
                }),
            }),
        };
        Ok((Arc::new(factory), config))
    }
    pub(crate) fn attach(&self, binding: watch::Receiver<BindingState>) -> io::Result<()> {
        let mut state = self.inner.state()?;
        if state.binding.is_some() {
            return Err(deny("NATIVE_MAPPING_BINDING_ALREADY_SET"));
        }
        state.binding = Some(binding);
        Ok(())
    }
    pub(crate) fn confirm_member(
        &self,
        member: MemberFence,
        view: &crate::ManagementView,
    ) -> io::Result<()> {
        let mut state = self.inner.state()?;
        let now = Instant::now();
        let version = self.inner.version.load(Ordering::Acquire);
        if version == u64::MAX || version < state.management_high_water {
            state.policy.poison();
            state.allowed = false;
            return Err(deny("NATIVE_MAPPING_NOT_CURRENT"));
        }
        state.management_high_water = version;
        if !Arc::ptr_eq(&self.inner.ready, &view.ready)
            || !Arc::ptr_eq(&self.inner.version, &view.version)
            || !management_allowed(view, member, self.inner.permit.local_node_id(), version)
        {
            state.allowed = false;
            state.policy.revoke();
            return Err(deny("NATIVE_MAPPING_NOT_CURRENT"));
        }
        if version != state.management_version {
            state.policy.revoke();
            state.management_version = version;
        }
        let merged = match state.member.merge(member, now) {
            Ok(member) => member,
            Err(error) => {
                state.allowed = false;
                state.policy.revoke();
                return Err(core_error(error));
            }
        };
        state.member = merged;
        state.allowed = true;
        if let Some((revision, valid)) = state.binding() {
            state.policy.refresh(merged, revision, valid, now);
        }
        if !self.inner.management_current(&mut state) {
            state.allowed = false;
            state.policy.revoke();
            return Err(deny("NATIVE_MAPPING_NOT_CURRENT"));
        }
        Ok(())
    }
    pub(crate) fn revoke(&self) {
        if let Ok(mut state) = self.inner.state() {
            state.allowed = false;
            state.policy.revoke();
        }
    }
}

#[derive(Clone, Copy)]
enum Phase {
    Idle,
    Announce,
    Address { mapping: Option<Token> },
    Map { token: Token, confirmed: bool },
}
struct Datagram {
    inner: Arc<Inner>,
    socket: AsyncFd<UdpSocket>,
    _connection: ConnectionLease,
    protocol: Protocol,
    purpose: Purpose,
    cleanup_scope: Option<u64>,
    context: Token,
    /// A consumed rate-limit rejection retires this control socket, not the shared capability.
    failed: AtomicBool,
    phase: Mutex<Phase>,
}
impl fmt::Debug for Datagram {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeMappingDatagram")
    }
}
impl controlled::Factory for Factory {
    fn datagram(
        &self,
        binding: &GatewayBinding,
        protocol: Protocol,
        purpose: Purpose,
    ) -> io::Result<Box<dyn controlled::Datagram>> {
        self.datagram_scoped(binding, protocol, purpose, None)
    }

    fn datagram_scoped(
        &self,
        binding: &GatewayBinding,
        protocol: Protocol,
        purpose: Purpose,
        scope: Option<u64>,
    ) -> io::Result<Box<dyn controlled::Datagram>> {
        check_scope(purpose, scope)?;
        if binding != &self.inner.binding {
            return Err(deny("NATIVE_MAPPING_BINDING_MISMATCH"));
        }
        let protocol_grant = mapping_protocol(protocol)?;
        let mut state = self.inner.state()?;
        self.inner.observed_mesh()?;
        self.inner
            .permit
            .core()
            .check_mapping_target(
                protocol_grant,
                Transport::Udp,
                self.inner.target_for(protocol),
            )
            .map_err(core_error)?;
        let now = Instant::now();
        match purpose {
            Purpose::Live => {
                let (revision, valid) = state
                    .binding()
                    .ok_or_else(|| deny("NATIVE_MAPPING_BINDING_UNAVAILABLE"))?;
                let member = state.member;
                if !state.allowed
                    || !state.policy.refresh(member, revision, valid, now)
                    || !self.inner.management_current(&mut state)
                {
                    return Err(deny("NATIVE_MAPPING_NOT_CURRENT"));
                }
            }
            Purpose::Cleanup { .. } => {
                let request = cleanup_request(protocol, purpose, *self.inner.mesh.ip())?;
                if !state
                    .policy
                    .cleanup_with_scope(purpose, request, now, scope)
                {
                    return Err(deny("NATIVE_MAPPING_OWNER_UNKNOWN"));
                }
            }
        }
        let context = Token {
            epoch: state.policy.epoch,
            binding: state.policy.binding.unwrap_or(0),
            socket: state.serial(true)?,
            operation: 0,
        };
        let connection = self
            .inner
            .permit
            .core()
            .acquire_connection()
            .map_err(core_error)?;
        let socket = UdpSocket::from(bee_platform::udp::udp_fd(false)?);
        super::super::set_device(socket.as_raw_fd(), &self.inner.device, self.inner.interface)
            .map_err(core_error)?;
        let local = super::super::Address::new(SocketAddrV4::new(*self.inner.mesh.ip(), 0).into());
        let (address, length) = local.parts();
        // SAFETY: address and length refer to a live, initialized sockaddr for this family.
        if unsafe { libc::bind(socket.as_raw_fd(), address, length) } != 0 {
            return Err(io::Error::last_os_error());
        }
        self.inner.socket(&socket, protocol, false)?;
        if protocol == Protocol::UpnpSsdp {
            // A search is multicast: pin it to the declared interface before it leaves.
            ssdp_multicast(&socket, *self.inner.mesh.ip())?;
        }
        #[cfg(all(test, feature = "isolated-kernel-fixture"))]
        {
            let mut cookie = 0u64;
            let mut length = std::mem::size_of::<u64>() as libc::socklen_t;
            // SAFETY: both output objects are correctly sized and the owned socket is live.
            if unsafe {
                libc::getsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_NETNS_COOKIE,
                    std::ptr::from_mut(&mut cookie).cast(),
                    &mut length,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            if length as usize != std::mem::size_of::<u64>() || cookie == 0 {
                return Err(deny("NATIVE_MAPPING_SOCKET_COOKIE"));
            }
            // Metadata only: the preceding production checks validate device/index and namespace.
            eprintln!(
                "native_mapping_control scope={} origin={scope:?} protocol={protocol:?} live={} local={} gateway={} checked_device_index={} namespace_cookie={cookie}",
                context.socket,
                purpose == Purpose::Live,
                socket.local_addr()?,
                self.inner.target_for(protocol),
                self.inner.interface
            );
        }
        // SAFETY: the owned UdpSocket stays in AsyncFd until drop; its FD is never swapped.
        let socket = unsafe { AsyncFd::register(socket) }?;
        Ok(Box::new(Datagram {
            inner: self.inner.clone(),
            socket,
            _connection: connection,
            protocol,
            purpose,
            cleanup_scope: scope,
            context,
            failed: AtomicBool::new(false),
            phase: Mutex::new(Phase::Idle),
        }))
    }
    /// Mints the mapping scope of one UPnP attempt and copies the facts a scan must reproduce.
    ///
    /// `expected_external` is `None` for a first creation and `Some(port)` for a renewal or a
    /// rebuild on that port. The three results stay distinct: `Ok(Some)` is the only usable scope,
    /// `Ok(None)` says this factory found no confirmed anchor, and `Err` is a refusal that must
    /// never be read as "no anchor".
    fn http_mapping_scope(
        &self,
        binding: &GatewayBinding,
        expected_external: Option<u16>,
    ) -> io::Result<Option<u64>> {
        if binding != &self.inner.binding {
            return Err(deny("NATIVE_MAPPING_BINDING_MISMATCH"));
        }
        let now = Instant::now();
        self.inner.observed_mesh()?;
        let mut state = self.inner.state()?;
        state.prune(now);
        let Some((revision, valid)) = state.binding() else {
            return Err(deny("NATIVE_MAPPING_BINDING_UNAVAILABLE"));
        };
        let member = state.member;
        // Minting re-checks the current authorization; an anchor never authorizes anything.
        if !state.allowed
            || !state.policy.refresh(member, revision, valid, now)
            || !self.inner.management_current(&mut state)
        {
            return Err(deny("NATIVE_MAPPING_NOT_CURRENT"));
        }
        if !scope_room(state.http_scopes.len()) {
            return Err(deny("NATIVE_MAPPING_SCOPE_CAPACITY"));
        }
        // Unknown isolation is judged before minting, so a retry storm cannot fill the registry.
        if expected_external.is_none() && state.policy.upnp_isolated(now) {
            return Err(deny("NATIVE_MAPPING_UNKNOWN_ISOLATED"));
        }
        let expect = match expected_external {
            None => None,
            Some(external) => {
                if external == 0 {
                    return Err(deny("NATIVE_MAPPING_ANCHOR_DENIED"));
                }
                match state.anchor(external, now) {
                    Some(expect) => Some(expect),
                    None => return Ok(None),
                }
            }
        };
        let scope = state.mint()?;
        state.http_scopes.insert(
            scope,
            HttpAttempt {
                minted: now,
                expect,
                external_ip: None,
                map: None,
                granted: None,
                proof: None,
            },
        );
        Ok(Some(scope))
    }

    /// One IGD HTTP exchange: per-action checks, one control object, one absolute deadline, and an
    /// ownership proof rebuilt from the actual reply. Dropping the future cancels its I/O, and the
    /// attempt guard keeps or removes the ledger record.
    fn http<'a>(
        &'a self,
        binding: &'a GatewayBinding,
        purpose: Purpose,
        request: HttpRequest,
        scope: Option<u64>,
    ) -> IoFuture<'a, Vec<u8>> {
        Box::pin(async move {
            // One thin layer observes this exchange: the method, the destination and the outcome the
            // body itself produced. Every early return and `?` keeps its exact meaning, so nothing
            // is retried, reclassified or rewritten, and the future is still cancelled by dropping.
            #[cfg(all(test, feature = "isolated-kernel-fixture"))]
            let (method, destination, live) =
                (request.method, request.target, purpose == Purpose::Live);
            #[cfg(all(test, feature = "isolated-kernel-fixture"))]
            eprintln!(
                "native_mapping_http begin live={live} method={method:?} \
                 target={destination}"
            );
            // The binding exists to report the outcome; without the test feature the layer is a
            // plain pass-through, so the tail could otherwise be inlined.
            #[allow(clippy::let_and_return)]
            let result = async {
                if binding != &self.inner.binding {
                    return Err(deny("NATIVE_MAPPING_BINDING_MISMATCH"));
                }
                let target = request.target;
                let now = Instant::now();
                let (plan, deadline) = {
                    // The ledger guard must not live across the HTTP await.
                    let mut state = self.inner.state()?;
                    state.prune(now);
                    let scope = match request.method {
                        // Discovery never belongs to a mapping attempt.
                        Method::Get => {
                            if scope.is_some()
                                || !request.body.is_empty()
                                || !request.headers.is_empty()
                            {
                                return Err(deny("NATIVE_MAPPING_SCOPE_DENIED"));
                            }
                            None
                        }
                        Method::Post => {
                            let scope = scope.filter(|scope| *scope != 0 && *scope != u64::MAX);
                            let Some(scope) = scope else {
                                return Err(deny("NATIVE_MAPPING_SCOPE_DENIED"));
                            };
                            if !state.http_scopes.contains_key(&scope) {
                                return Err(deny("NATIVE_MAPPING_SCOPE_DENIED"));
                            }
                            Some(scope)
                        }
                    };
                    self.inner.observed_mesh()?;
                    self.inner
                        .permit
                        .core()
                        .check_mapping_target(MappingProtocol::Upnp, Transport::Tcp, target)
                        .map_err(core_error)?;
                    // A live mapping request must still be authorized when it starts; cleanup only
                    // revalidates the transport facts below, because membership may be gone.
                    if purpose == Purpose::Live && scope.is_some() {
                        let Some((revision, valid)) = state.binding() else {
                            return Err(deny("NATIVE_MAPPING_BINDING_UNAVAILABLE"));
                        };
                        let member = state.member;
                        if !state.allowed
                            || !state.policy.refresh(member, revision, valid, now)
                            || !self.inner.management_current(&mut state)
                        {
                            return Err(deny("NATIVE_MAPPING_NOT_CURRENT"));
                        }
                    }
                    let plan = match scope {
                        None => HttpPlan::Discovery,
                        Some(scope) => {
                            let binding_state = state.binding();
                            self.plan_http(
                                &mut state,
                                purpose,
                                scope,
                                binding_state,
                                &request,
                                now,
                            )?
                        }
                    };
                    // A revoked or expired permit is reported as such: collapsing it into a
                    // deadline would hide the real reason the mapping stopped.
                    let budget = permit_budget(&self.inner.permit).map_err(core_error)?;
                    let deadline = http_deadline(now, purpose, budget, state.policy.fence)
                        .ok_or_else(|| deny("NATIVE_MAPPING_DEADLINE"))?;
                    (plan, deadline)
                };
                // A connect or exchange that never settles must not leave a claimed mapping.
                let mut attempt = AttemptGuard::new(
                    &self.inner,
                    match plan {
                        HttpPlan::Add { scope } => Some(scope),
                        _ => None,
                    },
                );
                self.inner
                    .permit
                    .core()
                    .charge_control(1)
                    .map_err(core_error)?;
                let _connection = self
                    .inner
                    .permit
                    .core()
                    .acquire_connection()
                    .map_err(core_error)?;
                let socket = tokio::net::TcpSocket::new_v4()?;
                self.inner.describe(socket.as_raw_fd())?;
                super::super::set_device(
                    socket.as_raw_fd(),
                    &self.inner.device,
                    self.inner.interface,
                )
                .map_err(core_error)?;
                socket.bind(std::net::SocketAddr::from((*self.inner.mesh.ip(), 0)))?;
                let local = socket.local_addr()?;
                self.inner
                    .http_boundary(socket.as_raw_fd(), local, target)?;
                // The connect shares the same absolute deadline as every later byte.
                let stream = tokio::time::timeout_at(
                    tokio::time::Instant::from_std(deadline),
                    socket.connect(target),
                )
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
                if let HttpPlan::Add { scope } = plan {
                    // The mapping may already be written from here on, so its window starts now.
                    let mut state = self.inner.state()?;
                    if !state.policy.upnp_sent(scope, Instant::now()) {
                        return Err(deny("NATIVE_MAPPING_EXCHANGE_MISSING"));
                    }
                }
                // The connect is the only moment this socket's identity is established.
                let identity = StreamIdentity::capture(&stream, target)?;
                let mut stream = HttpStream {
                    inner: self.inner.clone(),
                    stream,
                    target,
                    identity,
                    failed: AtomicBool::new(false),
                };
                let bytes = http_with_io(
                    &mut stream,
                    request,
                    tokio::time::Instant::from_std(deadline),
                )
                .await?;
                // A reply is only a claim until the same socket boundary still holds; a whole body
                // may leave a retired peer, which only completion may accept.
                stream.check_completed()?;
                drop(stream);
                let now = Instant::now();
                let mut state = self.inner.state()?;
                state.prune(now);
                if purpose == Purpose::Live {
                    if !state.allowed || !self.inner.management_current(&mut state) {
                        return Err(deny("NATIVE_MAPPING_NOT_CURRENT"));
                    }
                    // An Add is only confirmable while its own token is still current.
                    let token = match plan {
                        HttpPlan::Add { scope } => state
                            .policy
                            .records
                            .iter()
                            .find(|record| record.token.socket == scope)
                            .map(|record| record.token),
                        _ => None,
                    };
                    if let Some(token) = token {
                        let binding_state = state.binding();
                        if !state.policy.current(token, binding_state, now) {
                            return Err(deny("NATIVE_MAPPING_NOT_CURRENT"));
                        }
                    }
                } else {
                    // Cleanup revalidates the transport facts only; membership may already be gone.
                    self.inner.observed_mesh()?;
                    self.inner
                        .permit
                        .core()
                        .check_mapping_target(MappingProtocol::Upnp, Transport::Tcp, target)
                        .map_err(core_error)?;
                }
                match plan {
                    HttpPlan::Discovery => {}
                    HttpPlan::Address { scope } => {
                        if let Ok(message) = controlled::inspect_soap_response(
                            &bytes,
                            "GetExternalIPAddressResponse",
                        ) {
                            let address = message
                                .field("NewExternalIPAddress")
                                .ok()
                                .flatten()
                                .and_then(|value| value.trim().parse::<Ipv4Addr>().ok())
                                .filter(|address| unicast(*address));
                            if let (Some(address), Some(attempt)) =
                                (address, state.http_scopes.get_mut(&scope))
                            {
                                // Only this scope learns the address; the vendor never supplies it.
                                attempt.external_ip = Some(address);
                            }
                        }
                    }
                    HttpPlan::Scan { scope } => {
                        if let Ok(message) = controlled::inspect_soap_response(
                            &bytes,
                            "GetGenericPortMappingEntryResponse",
                        ) && let Some(seen) = entry(&message)
                        {
                            if let Some(attempt) = state.http_scopes.get_mut(&scope) {
                                attempt.observe(&seen, *self.inner.mesh.ip(), now);
                            }
                            state.publish(scope, purpose, now);
                        }
                        // 713 (no entry), any other fault, a timeout or an over-budget index stay
                        // Unknown: nothing is published, deleted or proven.
                    }
                    HttpPlan::Add { scope } => {
                        let requested = state
                            .http_scopes
                            .get(&scope)
                            .and_then(|attempt| attempt.map.as_ref())
                            .and_then(|map| map.requested);
                        let action = match requested {
                            Some(_) => "AddPortMappingResponse",
                            None => "AddAnyPortMappingResponse",
                        };
                        match controlled::inspect_soap_response(&bytes, action) {
                            Ok(message) => {
                                let granted = match requested {
                                    // AddPortMapping maps the port the body named.
                                    Some(port) => Some(port),
                                    // AddAnyPortMapping only grants what it reserved.
                                    None => message
                                        .field("NewReservedPort")
                                        .ok()
                                        .flatten()
                                        .and_then(|value| value.trim().parse::<u16>().ok())
                                        .filter(|port| *port != 0),
                                };
                                if let (Some(port), Some(attempt)) =
                                    (granted, state.http_scopes.get_mut(&scope))
                                {
                                    // The post-Add scan still has to prove this exact port.
                                    attempt.granted = Some((port, now));
                                }
                            }
                            Err(controlled::SoapError::Fault(code))
                                if SOAP_REFUSALS.contains(&code) =>
                            {
                                // A parsed refusal releases the pending record for a retry.
                                state.policy.upnp_refuse(scope);
                            }
                            Err(_) => {}
                        }
                    }
                    HttpPlan::Delete { scope } => {
                        match controlled::inspect_soap_response(&bytes, "DeletePortMappingResponse")
                        {
                            // 714 is the race where the entry vanished after our own scan proved it.
                            Ok(_) | Err(controlled::SoapError::Fault(714)) => {
                                state.policy.upnp_deleted(scope);
                                state.withdraw_owner(scope);
                                state.http_scopes.remove(&scope);
                            }
                            Err(_) => {}
                        }
                    }
                }
                attempt.settle();
                Ok(bytes)
            }
            .await;
            #[cfg(all(test, feature = "isolated-kernel-fixture"))]
            {
                // The outcome of this whole exchange, including the refusals and boundary failures
                // that never reached the codec. Only the code is printed: no header, body or nonce.
                match &result {
                    Ok(bytes) => eprintln!(
                        "native_mapping_http end live={live} method={method:?} \
                         target={destination} ok_bytes={}",
                        bytes.len()
                    ),
                    Err(error) => eprintln!(
                        "native_mapping_http end live={live} method={method:?} \
                         target={destination} error={error:?}"
                    ),
                }
            }
            result
        })
    }
}

impl Factory {
    /// Checks one SOAP action against the ledger before any byte is charged or sent.
    fn plan_http(
        &self,
        state: &mut State,
        purpose: Purpose,
        scope: u64,
        binding: Option<(u64, bool)>,
        request: &HttpRequest,
        now: Instant,
    ) -> io::Result<HttpPlan> {
        // The controlled request carries exactly the action header and content type it was built
        // with; anything else is not the SOAP exchange this host authorized.
        if request.headers.len() != 2
            || request
                .headers
                .iter()
                .filter(|header| header.0.eq_ignore_ascii_case("soapaction"))
                .count()
                != 1
            || !request.headers.iter().any(|header| {
                header.0.eq_ignore_ascii_case("content-type")
                    && header.1.eq_ignore_ascii_case("text/xml")
            })
        {
            return Err(deny("NATIVE_MAPPING_SOAP_DENIED"));
        }
        let action =
            action_header(&request.headers).ok_or_else(|| deny("NATIVE_MAPPING_SOAP_DENIED"))?;
        // The decoded body decides the action; the header cannot name a different one.
        let body = controlled::inspect_soap_request(&request.body)
            .map_err(|_| deny("NATIVE_MAPPING_SOAP_DENIED"))?;
        if body.action() != action {
            return Err(deny("NATIVE_MAPPING_SOAP_DENIED"));
        }
        let mesh = self.inner.mesh;
        match purpose {
            Purpose::Live => match action {
                "GetExternalIPAddress" => Ok(HttpPlan::Address { scope }),
                "GetGenericPortMappingEntry" => {
                    // Every scan entry is one charged request; the index names which entry.
                    if !scan_index(&body) {
                        return Err(deny("NATIVE_MAPPING_SOAP_DENIED"));
                    }
                    Ok(HttpPlan::Scan { scope })
                }
                "AddPortMapping" | "AddAnyPortMapping" => {
                    let facts =
                        add_facts(&body, mesh).ok_or_else(|| deny("NATIVE_MAPPING_SOAP_DENIED"))?;
                    let requested = match action {
                        // AddPortMapping must name the port it maps; AddAnyPortMapping may not.
                        "AddPortMapping" => Some(
                            facts
                                .requested
                                .ok_or_else(|| deny("NATIVE_MAPPING_SOAP_DENIED"))?,
                        ),
                        _ => None,
                    };
                    let Some(binding_state) = binding else {
                        return Err(deny("NATIVE_MAPPING_BINDING_UNAVAILABLE"));
                    };
                    let operation = state.serial(false)?;
                    // The Add record reuses the attempt's own token and request view; the live
                    // policy and the observed binding are re-checked inside `upnp_begin`.
                    let token = Token {
                        epoch: state.policy.epoch,
                        binding: binding_state.0,
                        socket: scope,
                        operation,
                    };
                    if !state.policy.upnp_begin(
                        token,
                        UpnpRequestView::Map {
                            internal_port: facts.internal_port,
                            requested,
                        },
                        &facts.description,
                        binding,
                        now,
                    ) {
                        return Err(deny("NATIVE_MAPPING_HTTP_DENIED"));
                    }
                    let Some(attempt) = state.http_scopes.get_mut(&scope) else {
                        return Err(deny("NATIVE_MAPPING_SCOPE_DENIED"));
                    };
                    attempt.map = Some(MapFacts {
                        internal_port: facts.internal_port,
                        requested,
                        description: facts.description,
                    });
                    attempt.granted = None;
                    // An Add invalidates every proof this scope had: only a later scan may grant.
                    attempt.proof = None;
                    Ok(HttpPlan::Add { scope })
                }
                _ => Err(deny("NATIVE_MAPPING_ACTION_DENIED")),
            },
            Purpose::Cleanup {
                internal_port,
                external_port,
                nonce,
            } => match action {
                "GetGenericPortMappingEntry" => {
                    if !scan_index(&body) {
                        return Err(deny("NATIVE_MAPPING_SOAP_DENIED"));
                    }
                    // A cleanup scan proves the owned tuple; it never publishes or grants.
                    if internal_port != mesh.port()
                        || nonce.is_some()
                        || !state.policy.upnp_cleanable(scope, external_port, now)
                    {
                        return Err(deny("NATIVE_MAPPING_CLEANUP_DENIED"));
                    }
                    Ok(HttpPlan::Scan { scope })
                }
                // `Purpose` is only an upper bound of the record; the body names the tuple.
                "DeletePortMapping" => {
                    let external =
                        delete_tuple(&body).ok_or_else(|| deny("NATIVE_MAPPING_CLEANUP_DENIED"))?;
                    if external != external_port || internal_port != mesh.port() || nonce.is_some()
                    {
                        return Err(deny("NATIVE_MAPPING_CLEANUP_DENIED"));
                    }
                    if !state.policy.upnp_cleanable(scope, external, now) {
                        return Err(deny("NATIVE_MAPPING_CLEANUP_DENIED"));
                    }
                    // No fresh same-scope proof, no DeletePortMapping.
                    let Some(attempt) = state.http_scopes.get(&scope) else {
                        return Err(deny("NATIVE_MAPPING_CLEANUP_DENIED"));
                    };
                    if !attempt.fresh_proof(external, now) {
                        return Err(deny("NATIVE_MAPPING_CLEANUP_DENIED"));
                    }
                    Ok(HttpPlan::Delete { scope })
                }
                _ => Err(deny("NATIVE_MAPPING_ACTION_DENIED")),
            },
        }
    }
}
impl Datagram {
    /// A rejected control socket cannot overtake another operation's retirement while locked.
    fn retired(&self) -> io::Result<()> {
        if self.failed.load(Ordering::Acquire) {
            return Err(deny("NATIVE_MAPPING_SOCKET_EXHAUSTED"));
        }
        Ok(())
    }
    fn current(&self, state: &mut State, connected: bool) -> io::Result<()> {
        self.inner
            .socket(self.socket.get_ref(), self.protocol, connected)?;
        if self.purpose == Purpose::Live
            && (!state.allowed
                || !state
                    .policy
                    .current(self.context, state.binding(), Instant::now())
                || !self.inner.management_current(state))
        {
            return Err(deny("NATIVE_MAPPING_NOT_CURRENT"));
        }
        Ok(())
    }
    fn deadline(&self) -> io::Result<tokio::time::Instant> {
        let mut state = self.inner.state()?;
        self.retired()?;
        self.current(&mut state, self.protocol != Protocol::UpnpSsdp)?;
        let now = Instant::now();
        let duration = if self.purpose == Purpose::Live {
            Duration::from_secs(10)
        } else {
            Duration::from_secs(2)
        };
        let mut deadline = now
            .checked_add(duration.min(permit_budget(&self.inner.permit).map_err(core_error)?))
            .ok_or_else(|| deny("NATIVE_MAPPING_DEADLINE"))?;
        if self.purpose == Purpose::Live {
            let member = state
                .policy
                .fence
                .ok_or_else(|| deny("NATIVE_MAPPING_NOT_CURRENT"))?;
            deadline = deadline.min(member.deadline);
            if let Some(management_limit) = member.management_deadline {
                deadline = deadline.min(management_limit);
            }
        }
        Ok(deadline.into())
    }
    fn try_send(&self, bytes: &[u8]) -> io::Result<usize> {
        let mut state = self.inner.state()?;
        self.retired()?;
        self.current(&mut state, true)?;
        let mut phase = self
            .phase
            .lock()
            .map_err(|_| deny("NATIVE_MAPPING_POISONED"))?;
        let request = checked_request(self.protocol, bytes)?;
        let mut new_token = None;
        let mut retry = None;
        let next = if self.purpose != Purpose::Live {
            check_scope(self.purpose, self.cleanup_scope)?;
            if !state.policy.cleanup_with_scope(
                self.purpose,
                request,
                Instant::now(),
                self.cleanup_scope,
            ) {
                return Err(deny("NATIVE_MAPPING_CLEANUP_DENIED"));
            }
            if let Some(scope) = self.cleanup_scope {
                state.withdraw_owner(scope);
            }
            *phase
        } else {
            match request {
                Request::Pcp(PcpRequestView::Announce { client_ip })
                    if client_ip == *self.inner.mesh.ip()
                        && matches!(*phase, Phase::Idle | Phase::Announce) =>
                {
                    Phase::Announce
                }
                Request::Pmp(NatPmpRequestView::ExternalAddress)
                    if matches!(
                        *phase,
                        Phase::Idle
                            | Phase::Address { .. }
                            | Phase::Map {
                                confirmed: true,
                                ..
                            }
                    ) =>
                {
                    let mapping = match *phase {
                        Phase::Map {
                            token,
                            confirmed: true,
                        } => Some(token),
                        Phase::Address { mapping } => mapping,
                        _ => None,
                    };
                    Phase::Address { mapping }
                }
                Request::Pcp(PcpRequestView::Map { .. })
                | Request::Pmp(NatPmpRequestView::Map { .. }) => match *phase {
                    Phase::Idle => {
                        let operation = state.serial(false)?;
                        let binding = state.binding();
                        let token = state
                            .policy
                            .begin_exchange(
                                self.context.socket,
                                operation,
                                request,
                                bytes,
                                binding,
                                Instant::now(),
                            )
                            .ok_or_else(|| deny("NATIVE_MAPPING_REQUEST_DENIED"))?;
                        new_token = Some(token);
                        Phase::Map {
                            token,
                            confirmed: false,
                        }
                    }
                    Phase::Map {
                        token,
                        confirmed: false,
                    } => {
                        let record = state
                            .policy
                            .records
                            .iter()
                            .find(|record| record.token == token)
                            .ok_or_else(|| deny("NATIVE_MAPPING_EXCHANGE_MISSING"))?;
                        if record.wire.as_deref() != Some(bytes)
                            || record.sent_at.is_none()
                            || record.superseded
                            || Instant::now() >= record.expires
                        {
                            return Err(deny("NATIVE_MAPPING_RETRY_DENIED"));
                        }
                        retry = Some(token);
                        *phase
                    }
                    _ => return Err(deny("NATIVE_MAPPING_NEW_EXCHANGE_REQUIRES_NEW_SOCKET")),
                },
                _ => return Err(deny("NATIVE_MAPPING_REQUEST_DENIED")),
            }
        };
        // The pre-syscall clock is a conservative earliest possible grant start.
        let sent_at = Instant::now();
        let result = self
            .inner
            .permit
            .core()
            .charge_datagram(bytes.len())
            .map_err(core_error)
            .and_then(|()| self.socket.get_ref().send(bytes));
        let sent = match result {
            Ok(sent) => sent,
            Err(error) => {
                if let Some(token) = new_token {
                    state.policy.failed_before_send(token);
                }
                return Err(error);
            }
        };
        if sent != bytes.len() {
            state.policy.poison();
            return Err(io::ErrorKind::WriteZero.into());
        }
        *phase = next;
        let binding = state.binding();
        let eligible = if let Some(token) = new_token {
            state.policy.full_sent(token, binding, sent_at)
        } else if let Some(token) = retry {
            state
                .policy
                .retry_sent(token, self.context.socket, bytes, binding, sent_at)
        } else {
            true
        };
        if self.purpose == Purpose::Live
            && (!eligible
                || !state
                    .policy
                    .current(self.context, state.binding(), Instant::now())
                || !self.inner.management_current(&mut state))
        {
            return Err(deny("NATIVE_MAPPING_NOT_CURRENT"));
        }
        Ok(sent)
    }
    /// One SSDP search datagram, sent from the declared mesh socket to a declared discovery
    /// destination. A search owns no mapping record, so this path keeps no exchange state.
    fn try_send_to(&self, bytes: &[u8], target: SocketAddr) -> io::Result<usize> {
        if self.protocol != Protocol::UpnpSsdp || self.purpose != Purpose::Live {
            return Err(io::ErrorKind::Unsupported.into());
        }
        self.inner
            .permit
            .core()
            .check_mapping_target(MappingProtocol::Upnp, Transport::Udp, target)
            .map_err(core_error)?;
        let mut state = self.inner.state()?;
        self.retired()?;
        self.current(&mut state, false)?;
        let sent = self
            .inner
            .permit
            .core()
            .charge_datagram(bytes.len())
            .map_err(core_error)
            .and_then(|()| self.socket.get_ref().send_to(bytes, target))?;
        if sent != bytes.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(sent)
    }
    /// One SSDP reply and its real source. Only the declared gateway may answer.
    fn try_recv_from(&self, bytes: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        if self.protocol != Protocol::UpnpSsdp || self.purpose != Purpose::Live {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let mut state = self.inner.state()?;
        self.retired()?;
        self.current(&mut state, false)?;
        let (read, source) = receive_scoped(
            self.inner.permit.core(),
            self.socket.get_ref(),
            &self.failed,
            bytes,
        )?;
        let source = source.ok_or_else(|| deny("NATIVE_MAPPING_REPLY_SOURCE_OR_LENGTH"))?;
        if read > bytes.len() || *source.ip() != self.inner.binding.gateway_addr {
            return Err(deny("NATIVE_MAPPING_REPLY_SOURCE_OR_LENGTH"));
        }
        Ok((read, SocketAddr::V4(source)))
    }
    fn try_recv(&self, bytes: &mut [u8]) -> io::Result<usize> {
        let mut state = self.inner.state()?;
        self.retired()?;
        self.current(&mut state, true)?;
        if self.purpose != Purpose::Live {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let mut phase = self
            .phase
            .lock()
            .map_err(|_| deny("NATIVE_MAPPING_POISONED"))?;
        if matches!(*phase, Phase::Idle) {
            return Err(deny("NATIVE_MAPPING_NO_REQUEST"));
        }
        let (read, source) = receive_scoped(
            self.inner.permit.core(),
            self.socket.get_ref(),
            &self.failed,
            bytes,
        )?;
        if read > bytes.len() || source.map(SocketAddr::V4) != Some(self.inner.target()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "NATIVE_MAPPING_REPLY_SOURCE_OR_LENGTH",
            ));
        }
        let response = match self.protocol {
            Protocol::Pcp => controlled::pcp_response(&bytes[..read]).map(Response::Pcp),
            Protocol::NatPmp => controlled::nat_pmp_response(&bytes[..read]).map(Response::Pmp),
            // An SSDP reply never arrives on a connected socket; it comes through `recv_from`
            // as text the IGD client parses itself.
            Protocol::UpnpSsdp => return Err(io::ErrorKind::Unsupported.into()),
        };
        match response {
            // Preserve the SDK's own failure/fallback classification without granting ownership.
            Err(InspectError::NonSuccess) => {
                self.current(&mut state, true)?;
                return Ok(read);
            }
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "NATIVE_MAPPING_BAD_REPLY",
                ));
            }
            Ok(Response::Pcp(PcpResponseView::Announce { .. }))
                if matches!(*phase, Phase::Announce) => {}
            Ok(Response::Pmp(NatPmpResponseView::PublicAddress { ip, .. }))
                if matches!(*phase, Phase::Address { .. }) =>
            {
                if let Phase::Address {
                    mapping: Some(token),
                } = *phase
                {
                    let port = state
                        .policy
                        .records
                        .iter()
                        .find(|record| record.token == token)
                        .and_then(|record| record.external)
                        .ok_or_else(|| deny("NATIVE_MAPPING_UNCONFIRMED_REPLY"))?;
                    let fact = Visible {
                        token,
                        protocol: Protocol::NatPmp,
                        external: SocketAddrV4::new(ip, port),
                    };
                    if !state.show(fact, Instant::now()) {
                        return Err(deny("NATIVE_MAPPING_UNCONFIRMED_REPLY"));
                    }
                }
            }
            Ok(response) => {
                let Phase::Map {
                    token,
                    confirmed: false,
                } = *phase
                else {
                    return Err(deny("NATIVE_MAPPING_UNEXPECTED_REPLY"));
                };
                let binding = state.binding();
                if !state
                    .policy
                    .confirm(token, response, binding, Instant::now())
                {
                    return Err(deny("NATIVE_MAPPING_UNCONFIRMED_REPLY"));
                }
                if let Response::Pcp(PcpResponseView::Map {
                    external_ip,
                    external_port,
                    ..
                }) = response
                {
                    let fact = Visible {
                        token,
                        protocol: Protocol::Pcp,
                        external: SocketAddrV4::new(external_ip, external_port),
                    };
                    if !state.show(fact, Instant::now()) {
                        return Err(deny("NATIVE_MAPPING_UNCONFIRMED_REPLY"));
                    }
                }
                *phase = Phase::Map {
                    token,
                    confirmed: true,
                };
            }
        }
        self.current(&mut state, true)?;
        Ok(read)
    }
}
impl controlled::Datagram for Datagram {
    fn mapping_scope(&self) -> Option<u64> {
        (self.purpose == Purpose::Live).then_some(self.context.socket)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        let mut state = self.inner.state()?;
        self.retired()?;
        self.current(&mut state, false)?;
        self.socket.get_ref().local_addr()
    }
    fn connect(&self, target: SocketAddr) -> io::Result<()> {
        let mut state = self.inner.state()?;
        self.retired()?;
        if self.protocol == Protocol::UpnpSsdp {
            // The search must stay unconnected: the group address is not the reply source.
            self.inner
                .permit
                .core()
                .check_mapping_target(MappingProtocol::Upnp, Transport::Udp, target)
                .map_err(core_error)?;
            return self.current(&mut state, false);
        }
        if target != self.inner.target() {
            return Err(deny("NATIVE_MAPPING_TARGET_DENIED"));
        }
        self.current(&mut state, false)?;
        self.socket.get_ref().connect(target)?;
        self.current(&mut state, true)
    }
    fn send<'a>(&'a self, bytes: &'a [u8]) -> IoFuture<'a, usize> {
        Box::pin(async move {
            let deadline = self.deadline()?;
            loop {
                let mut ready = tokio::time::timeout_at(deadline, self.socket.writable())
                    .await
                    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
                if let Ok(result) = ready.try_io(|_| self.try_send(bytes)) {
                    return result;
                }
            }
        })
    }
    fn recv<'a>(&'a self, bytes: &'a mut [u8]) -> IoFuture<'a, usize> {
        Box::pin(async move {
            let deadline = self.deadline()?;
            loop {
                let mut ready = tokio::time::timeout_at(deadline, self.socket.readable())
                    .await
                    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
                if let Ok(result) = ready.try_io(|_| self.try_recv(bytes)) {
                    return result;
                }
            }
        })
    }
    fn send_to<'a>(&'a self, bytes: &'a [u8], target: SocketAddr) -> IoFuture<'a, usize> {
        Box::pin(async move {
            let deadline = self.deadline()?;
            loop {
                let mut ready = tokio::time::timeout_at(deadline, self.socket.writable())
                    .await
                    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
                if let Ok(result) = ready.try_io(|_| self.try_send_to(bytes, target)) {
                    return result;
                }
            }
        })
    }
    fn recv_from<'a>(&'a self, bytes: &'a mut [u8]) -> IoFuture<'a, (usize, SocketAddr)> {
        Box::pin(async move {
            let deadline = self.deadline()?;
            loop {
                let mut ready = tokio::time::timeout_at(deadline, self.socket.readable())
                    .await
                    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
                if let Ok(result) = ready.try_io(|_| self.try_recv_from(bytes)) {
                    return result;
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    // Pure Core metadata, not a HostPermit or Native FD/fixture authorization.
    fn metadata_budget(bytes: u64, control: u16) -> bee_core::native::NativePermit {
        use bee_core::native::{
            Endpoint, Group, Host, HostBinding, Interface, Limits, Listener, NativePermit, Pins,
            Source, Spec,
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let address: SocketAddr = "192.0.2.1:4000".parse().unwrap();
        let spec = Spec {
            network_id: [1; 6],
            local_node_id: bee_core::identity::node_id(&[7; 32]),
            pins: Some(Pins {
                source: [2; 32],
                review: [3; 32],
                authorization: [4; 32],
            }),
            created_at: Some(now - 1),
            expires_at: Some(now + 60),
            hosts: vec![HostBinding {
                host: Host::new("local").unwrap(),
                public_key: [7; 32],
                group: Group::new("local").unwrap(),
            }],
            interfaces: vec![Interface {
                name: "eth0".into(),
                index: 2,
                addresses: vec![address.ip()],
            }],
            allowed_endpoints: vec![Endpoint {
                host: Host::new("local").unwrap(),
                protocol: Transport::Udp,
                address,
            }],
            listeners: vec![Listener {
                protocol: Transport::Udp,
                address,
                sources: vec![Source {
                    network: "192.0.2.0".parse().unwrap(),
                    prefix: 24,
                }],
            }],
            limits: Limits {
                max_connections: 2,
                max_bytes_per_second: bytes,
                control_objects_per_second: control,
            },
            cleanup_id: Some([5; 16]),
            public_dht: false,
            discovery_peers: false,
            gateway_mapping: None,
        };
        NativePermit::authorize(spec.clone(), &spec).unwrap()
    }

    fn local_pair() -> (UdpSocket, UdpSocket) {
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.connect(receiver.local_addr().unwrap()).unwrap();
        (receiver, sender)
    }

    fn assert_over_budget_closes(control_exhausted: bool) {
        let budget = metadata_budget(32, 2);
        if control_exhausted {
            budget.charge_datagram(0).unwrap();
            budget.charge_datagram(0).unwrap();
        }
        let (receiver, sender) = local_pair();
        let failed = AtomicBool::new(false);
        let size = if control_exhausted { 1 } else { 64 };
        sender.send(&vec![7; size]).unwrap();
        sender.send(&[9]).unwrap();
        let mut buffer = [0; 8];
        assert!(receive_scoped(&budget, &receiver, &failed, &mut buffer).is_err());
        assert!(
            budget.check().is_ok(),
            "a rate limit is not a shared revocation"
        );
        assert!(budget.acquire_connection().is_ok());
        assert!(failed.load(Ordering::Acquire));
        assert!(receive_scoped(&budget, &receiver, &failed, &mut buffer).is_err());
        assert_eq!(receiver.recv(&mut buffer).unwrap(), 1);
        assert_eq!(
            buffer[0], 9,
            "the retired socket must leave the next packet queued"
        );
    }

    #[test]
    fn consumed_oversized_receive_closes_before_another_read_or_exchange() {
        assert_over_budget_closes(false);
    }

    #[test]
    fn consumed_control_exhausted_receive_closes_before_another_read_or_exchange() {
        assert_over_budget_closes(true);
    }

    #[test]
    fn a_connected_reply_after_shared_budget_exhaustion_keeps_other_io_alive() {
        let budget = metadata_budget(32, 2);
        budget.charge_datagram(16).unwrap();
        budget.charge_datagram(16).unwrap();
        let (receiver, sender) = local_pair();
        receiver.connect(sender.local_addr().unwrap()).unwrap();
        sender.send(&[7]).unwrap();
        let failed = AtomicBool::new(false);
        assert!(receive_scoped(&budget, &receiver, &failed, &mut [0; 8]).is_err());
        assert!(failed.load(Ordering::Acquire));
        assert!(
            budget.check().is_ok(),
            "a shared rate limit must not become a shared revocation"
        );
    }

    /// A plain receive failure is not a budget rejection: the socket stays unmarked and the shared
    /// permit keeps its bytes, control and connections.
    #[test]
    fn ssdp_receive_io_error_is_not_a_budget_rejection() {
        let budget = metadata_budget(32, 2);
        let (receiver, _sender) = local_pair();
        let failed = AtomicBool::new(false);
        let mut buffer = [0; 8];
        let error = receive_scoped(&budget, &receiver, &failed, &mut buffer).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert!(!failed.load(Ordering::Acquire));
        assert!(budget.check().is_ok());
        assert!(budget.acquire_connection().is_ok());
    }

    #[test]
    fn received_length_and_control_are_charged_as_one_budget_attempt() {
        let budget = metadata_budget(32, 2);
        let (receiver, sender) = local_pair();
        let failed = AtomicBool::new(false);
        sender.send(&[7; 8]).unwrap();
        let mut buffer = [0; 16];
        let (read, source) = receive_scoped(&budget, &receiver, &failed, &mut buffer).unwrap();
        assert_eq!(read, 8);
        assert_eq!(
            source.map(SocketAddr::V4),
            Some(sender.local_addr().unwrap())
        );
        assert!(!failed.load(Ordering::Acquire));
        assert!(budget.charge_datagram(25).is_err());
        budget.charge_datagram(24).unwrap();
        assert!(budget.charge_datagram(0).is_err());
    }

    #[test]
    fn http_budget_rejections_retire_only_the_stream_owner() {
        for writing in [false, true] {
            let budget = metadata_budget(32, 2);
            let failed = AtomicBool::new(false);
            let error = if writing {
                budget
                    .with_write_budget(33, || -> io::Result<usize> {
                        panic!("no write may run without its budget reservation")
                    })
                    .unwrap_err()
            } else {
                budget.charge_bytes(33).unwrap_err()
            };
            let _ = reject_budget(&budget, &failed, error);
            assert!(failed.load(Ordering::Acquire));
            assert!(budget.check().is_ok());
            assert!(budget.acquire_connection().is_ok());
        }
    }

    #[test]
    fn non_rate_budget_errors_keep_shared_revocation() {
        let budget = metadata_budget(32, 2);
        let failed = AtomicBool::new(false);
        let _ = reject_budget(
            &budget,
            &failed,
            bee_core::Error::Transport(bee_core::TransportError::PolicyClosed),
        );
        assert!(budget.check().is_err());
        assert!(budget.acquire_connection().is_err());
    }

    #[test]
    fn scope_metadata_requires_a_live_allocator_or_an_explicit_cleanup_origin() {
        let cleanup = Purpose::Cleanup {
            internal_port: 4000,
            external_port: 5000,
            nonce: None,
        };
        assert!(check_scope(Purpose::Live, None).is_ok());
        assert!(check_scope(Purpose::Live, Some(1)).is_err());
        assert!(check_scope(cleanup, None).is_err());
        assert!(check_scope(cleanup, Some(0)).is_err());
        assert!(check_scope(cleanup, Some(u64::MAX)).is_err());
        assert!(check_scope(cleanup, Some(1)).is_ok());
    }

    #[test]
    fn wire_and_cleanup_metadata_cannot_switch_protocol_or_purpose() {
        assert_eq!(
            checked_request(Protocol::NatPmp, &[0, 0]).unwrap(),
            Request::Pmp(NatPmpRequestView::ExternalAddress)
        );
        assert!(checked_request(Protocol::Pcp, &[0, 0]).is_err());
        // An SSDP search is discovery only: it carries no wire record but speaks for upnp.
        assert_eq!(
            checked_request(Protocol::UpnpSsdp, &[0, 0]).unwrap(),
            Request::Upnp(UpnpRequestView::Search)
        );
        assert_eq!(
            mapping_protocol(Protocol::UpnpSsdp).unwrap(),
            MappingProtocol::Upnp
        );
        let ip = Ipv4Addr::new(11, 0, 0, 1);
        assert!(cleanup_request(Protocol::NatPmp, Purpose::Live, ip).is_err());
        let pcp = Purpose::Cleanup {
            internal_port: 4000,
            external_port: 5000,
            nonce: Some([7; 12]),
        };
        assert!(cleanup_request(Protocol::NatPmp, pcp, ip).is_err());
        assert!(matches!(
            cleanup_request(Protocol::Pcp, pcp, ip),
            Ok(Request::Pcp(PcpRequestView::Map {
                lifetime: 0,
                suggested_external_port: 0,
                ..
            }))
        ));
        let pmp = Purpose::Cleanup {
            internal_port: 4000,
            external_port: 5000,
            nonce: None,
        };
        assert!(cleanup_request(Protocol::Pcp, pmp, ip).is_err());
        assert!(
            cleanup_request(
                Protocol::NatPmp,
                Purpose::Cleanup {
                    internal_port: 4000,
                    external_port: 0,
                    nonce: None
                },
                ip
            )
            .is_err()
        );
        assert!(matches!(
            cleanup_request(Protocol::NatPmp, pmp, ip),
            Ok(Request::Pmp(NatPmpRequestView::Map {
                lifetime: 0,
                suggested_external_port: 0,
                ..
            }))
        ));
    }

    // Atomic fence model only; this does not exercise a Native FD or HostPermit.
    #[test]
    fn management_atomic_fence_rejects_unready_changed_and_max() {
        let ready = AtomicBool::new(true);
        let version = AtomicU64::new(7);
        assert!(management_current(
            ready.load(Ordering::Acquire),
            version.load(Ordering::Acquire),
            7
        ));
        ready.store(false, Ordering::Release);
        assert!(!management_current(
            ready.load(Ordering::Acquire),
            version.load(Ordering::Acquire),
            7
        ));
        ready.store(true, Ordering::Release);
        version.store(8, Ordering::Release);
        assert!(!management_current(
            ready.load(Ordering::Acquire),
            version.load(Ordering::Acquire),
            7
        ));
        version.store(u64::MAX, Ordering::Release);
        assert!(!management_current(
            ready.load(Ordering::Acquire),
            version.load(Ordering::Acquire),
            u64::MAX
        ));
    }

    #[test]
    fn socket_serial_overflow_is_terminal_without_reusing_an_identity() {
        let now = Instant::now();
        let member = MemberFence {
            revision: 1,
            deadline: now + Duration::from_secs(60),
            management_head: (1, bee_core::management::CommitId::from_bytes([1; 32])),
            management_deadline: Some(now + Duration::from_secs(30)),
            wall: 1,
            sampled: now,
        };
        let mut state = State {
            policy: Policy::new(Ipv4Addr::new(11, 0, 0, 1), 4000),
            visible: None,
            member,
            management_version: 1,
            management_high_water: 1,
            allowed: true,
            binding: None,
            socket_serial: u64::MAX - 2,
            operation_serial: 0,
            http_scopes: std::collections::BTreeMap::new(),
        };
        assert_eq!(state.serial(true).unwrap(), u64::MAX - 1);
        assert!(state.serial(true).is_err());
        assert_eq!(state.socket_serial, u64::MAX - 1);
        assert!(state.policy.terminal && !state.allowed);
        assert_eq!(state.binding(), None);
    }

    #[test]
    fn unconsumed_success_cannot_borrow_a_new_owner_on_the_same_tuple() {
        // Origin matching is metadata, not a Native HostPermit or FD fixture.
        let current = Visible {
            token: Token {
                epoch: 1,
                binding: 1,
                socket: 2,
                operation: 2,
            },
            protocol: Protocol::NatPmp,
            external: SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 2), 5000),
        };
        assert!(
            !current.matches_origin(Some(1), current.protocol, current.external),
            "unconsumed success A must not borrow owner B on the same tuple"
        );
        assert!(!current.matches_origin(None, current.protocol, current.external));
        assert!(current.matches_origin(Some(2), current.protocol, current.external));
    }

    #[test]
    fn visible_mapping_needs_an_address_and_the_current_confirmed_owner() {
        // Metadata contract only; no HostPermit, Native Factory or authorized FD is constructed.
        let now = Instant::now();
        let member = MemberFence {
            revision: 1,
            deadline: now + Duration::from_secs(60),
            management_head: (1, bee_core::management::CommitId::from_bytes([1; 32])),
            management_deadline: Some(now + Duration::from_secs(30)),
            wall: 1,
            sampled: now,
        };
        let (_source, reader) = watch::channel(BindingState {
            revision: 1,
            valid: true,
        });
        let mut policy = Policy::new(Ipv4Addr::new(11, 0, 0, 1), 4000);
        assert!(policy.refresh(member, 1, true, now));
        let mut state = State {
            policy,
            visible: None,
            member,
            management_version: 1,
            management_high_water: 1,
            allowed: true,
            binding: Some(reader),
            socket_serial: 0,
            operation_serial: 0,
            http_scopes: std::collections::BTreeMap::new(),
        };
        let mut request = [0u8; 12];
        request[1] = 1;
        request[4..6].copy_from_slice(&4000u16.to_be_bytes());
        request[8..12].copy_from_slice(&30u32.to_be_bytes());
        let request = Request::Pmp(controlled::nat_pmp_request(&request).unwrap());
        let mut reply = [0u8; 16];
        reply[1] = 129;
        reply[8..10].copy_from_slice(&4000u16.to_be_bytes());
        reply[10..12].copy_from_slice(&5000u16.to_be_bytes());
        reply[12..16].copy_from_slice(&30u32.to_be_bytes());
        let reply = Response::Pmp(controlled::nat_pmp_response(&reply).unwrap());
        let binding = Some((1, true));
        let first = state.policy.begin(1, 1, request, binding, now).unwrap();
        assert!(state.policy.full_sent(first, binding, now));
        assert!(state.policy.confirm(first, reply, binding, now));
        assert!(
            state.visible.is_none(),
            "PMP MAP ACK alone has no external IP"
        );
        let fact = Visible {
            token: first,
            protocol: Protocol::NatPmp,
            external: SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 2), 5000),
        };
        assert!(state.show(fact, now));
        assert!(state.owns_fact(fact, now));
        let second = state.policy.begin(2, 2, request, binding, now).unwrap();
        assert!(state.policy.full_sent(second, binding, now));
        assert!(
            !state.owns_fact(fact, now),
            "a new complete send retires the old publication"
        );
        assert!(state.policy.confirm(second, reply, binding, now));
        let next = Visible {
            token: second,
            ..fact
        };
        assert_ne!(next.token, fact.token);
        assert!(state.show(next, now));
        assert!(
            !state.show(fact, now),
            "a late old query cannot replace the new visible owner"
        );
        assert!(state.owns_fact(next, now));
        assert!(!state.owns_fact(next, now + Duration::from_secs(30)));
        state.withdraw_owner(second.socket);
        assert!(!state.owns_fact(next, now));
        assert!(
            !state.show(next, now),
            "a late address reply cannot revive a cleanup intent"
        );
        let gone = MappingFence {
            inner: Weak::new(),
            fact: next,
        };
        assert!(
            !gone.current(),
            "a reader cannot keep a dropped owner alive"
        );
        let old = MappingFence {
            inner: Weak::new(),
            fact,
        };
        assert_ne!(
            old, gone,
            "same tuple with a new scope is not the old fingerprint"
        );
        assert_eq!(gone, gone.clone());
    }

    fn fence_at(now: Instant) -> MemberFence {
        MemberFence {
            revision: 1,
            deadline: now + Duration::from_secs(60),
            management_head: (1, bee_core::management::CommitId::from_bytes([1; 32])),
            management_deadline: Some(now + Duration::from_secs(30)),
            wall: 1,
            sampled: now,
        }
    }

    fn state_at(now: Instant) -> (State, watch::Sender<BindingState>) {
        let member = fence_at(now);
        let (sender, reader) = watch::channel(BindingState {
            revision: 1,
            valid: true,
        });
        let mut policy = Policy::new(Ipv4Addr::new(11, 0, 0, 1), 47817);
        assert!(policy.refresh(member, 1, true, now));
        (
            State {
                policy,
                visible: None,
                member,
                management_version: 1,
                management_high_water: 1,
                allowed: true,
                binding: Some(reader),
                socket_serial: 0,
                operation_serial: 0,
                http_scopes: std::collections::BTreeMap::new(),
            },
            sender,
        )
    }

    fn soap(action: &str, fields: &[(&str, &str)]) -> SoapMessage {
        let arguments = fields
            .iter()
            .map(|(name, value)| format!("<{name}>{value}</{name}>"))
            .collect::<String>();
        let body = format!(
            "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><u:{action} xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">{arguments}</u:{action}></s:Body></s:Envelope>"
        );
        controlled::inspect_soap_request(body.as_bytes()).unwrap()
    }

    fn scanned(description: &str) -> Entry {
        Entry {
            remote_host: String::new(),
            external: 49_152,
            protocol: "UDP".into(),
            internal_port: 47817,
            internal_client: "11.0.0.1".into(),
            enabled: true,
            description: description.into(),
        }
    }

    fn add_attempt(now: Instant) -> HttpAttempt {
        HttpAttempt {
            minted: now,
            expect: None,
            external_ip: Some(Ipv4Addr::new(203, 0, 113, 7)),
            map: Some(MapFacts {
                internal_port: 47817,
                requested: Some(49_152),
                description: "pm-0123456789abcdef".into(),
            }),
            granted: None,
            proof: None,
        }
    }

    // The attempt's own private token: scope, epoch, observed binding and the Add's operation.
    fn upnp_token(state: &State, scope: u64, operation: u64) -> Token {
        Token {
            epoch: state.policy.epoch,
            binding: 1,
            socket: scope,
            operation,
        }
    }

    // One UPnP attempt on the mesh tuple through the binding every case here observes.
    fn upnp_begin(state: &mut State, scope: u64, requested: Option<u16>, now: Instant) -> bool {
        let operation = state.serial(false).unwrap();
        let token = upnp_token(state, scope, operation);
        state.policy.upnp_begin(
            token,
            UpnpRequestView::Map {
                internal_port: 47817,
                requested,
            },
            "pm-0123456789abcdef",
            Some((1, true)),
            now,
        )
    }

    // Pure ledger metadata: no HostPermit, Native FD or fixture authorization is constructed.
    #[test]
    fn upnp_anchor_ignores_the_epoch_but_requires_the_attempt_facts() {
        let now = Instant::now();
        let (mut state, _sender) = state_at(now);
        let scope = state.mint().unwrap();
        assert!(upnp_begin(&mut state, scope, Some(49_152), now));
        assert!(state.policy.upnp_sent(scope, now));
        assert!(state.policy.upnp_grant(scope, 49_152, now));
        let mut attempt = add_attempt(now);
        attempt.granted = Some((49_152, now));
        state.http_scopes.insert(scope, attempt);
        // A re-authorization advances the epoch; the record and its facts still anchor a renewal.
        state.policy.revoke();
        assert!(state.policy.refresh(fence_at(now), 1, true, now));
        let expect = state
            .anchor(49_152, now)
            .expect("a confirmed record anchors");
        assert_eq!(expect.description, "pm-0123456789abcdef");
        assert_eq!(expect.internal_port, 47817);
        assert_eq!(expect.internal_client, Ipv4Addr::new(11, 0, 0, 1));
        assert_eq!(expect.external, 49_152);
        assert!(state.anchor(49_153, now).is_none());
        assert!(
            state
                .anchor(
                    49_152,
                    now + Duration::from_secs(u64::from(super::super::UPNP_LEASE_SECS))
                )
                .is_none(),
            "an expired record is not an anchor"
        );
        // A record without attempt facts cannot be an anchor: no blind preferred port either.
        state.http_scopes.clear();
        assert!(state.anchor(49_152, now).is_none());
        // A superseded record is not an anchor; the tuple now belongs to the newer scope.
        let (mut state, _sender) = state_at(now);
        let first = state.mint().unwrap();
        assert!(upnp_begin(&mut state, first, Some(49_152), now));
        assert!(state.policy.upnp_sent(first, now));
        assert!(state.policy.upnp_grant(first, 49_152, now));
        state.http_scopes.insert(first, add_attempt(now));
        let second = state.mint().unwrap();
        assert!(upnp_begin(&mut state, second, Some(49_153), now));
        assert!(state.policy.upnp_sent(second, now));
        assert!(state.policy.upnp_grant(second, 49_153, now));
        assert!(
            state.anchor(49_152, now).is_none(),
            "a superseded owner is not an anchor"
        );
        assert!(
            state.anchor(49_153, now).is_none(),
            "the newer scope has no facts yet"
        );
    }

    #[test]
    fn expired_tombstones_are_reclaimed_and_capacity_heals() {
        let now = Instant::now();
        let (mut state, _sender) = state_at(now);
        for _ in 0..HTTP_SCOPE_CAP {
            let scope = state.mint().unwrap();
            assert!(
                scope_room(state.http_scopes.len()),
                "the registry still has room"
            );
            state.http_scopes.insert(scope, add_attempt(now));
        }
        assert!(!scope_room(state.http_scopes.len()), "the registry is full");
        // Nothing is evicted early; the first window reopening is what restores room.
        state.prune(
            now + Duration::from_secs(u64::from(super::super::UPNP_LEASE_SECS))
                - Duration::from_millis(1),
        );
        assert!(!scope_room(state.http_scopes.len()));
        state.prune(now + Duration::from_secs(u64::from(super::super::UPNP_LEASE_SECS)));
        assert!(state.http_scopes.is_empty() && scope_room(state.http_scopes.len()));
    }

    #[test]
    fn http_scopes_and_datagram_sockets_share_one_number_space() {
        // One allocator for both ID uses, so no interleaving can hand out the same number twice.
        let now = Instant::now();
        let (mut state, _sender) = state_at(now);
        assert_eq!(state.mint().unwrap(), 1);
        assert_eq!(state.serial(true).unwrap(), 2);
        assert_eq!(state.mint().unwrap(), 3);
        assert_eq!(state.serial(true).unwrap(), 4);
    }

    // Pure wire views: no HostPermit, Native FD or socket is involved.
    fn granted_pcp(policy: &mut Policy, now: Instant) -> Token {
        let mut request = [0u8; 60];
        request[0] = 2;
        request[1] = 1;
        request[4..8].copy_from_slice(&120u32.to_be_bytes());
        request[18..20].copy_from_slice(&[255, 255]);
        request[20..24].copy_from_slice(&[11, 0, 0, 1]);
        request[24..36].fill(7);
        request[36] = 17;
        request[40..42].copy_from_slice(&47817u16.to_be_bytes());
        request[54..56].copy_from_slice(&[255, 255]);
        let request = Request::Pcp(controlled::pcp_request(&request).unwrap());
        let binding = Some((1, true));
        let token = policy.begin(1, 1, request, binding, now).unwrap();
        assert!(policy.full_sent(token, binding, now));
        let mut reply = [0u8; 60];
        reply[0] = 2;
        reply[1] = 129;
        reply[4..8].copy_from_slice(&120u32.to_be_bytes());
        reply[24..36].fill(7);
        reply[36] = 17;
        reply[40..42].copy_from_slice(&47817u16.to_be_bytes());
        reply[42..44].copy_from_slice(&4242u16.to_be_bytes());
        reply[54..56].copy_from_slice(&[255, 255]);
        reply[56..60].copy_from_slice(&[203, 0, 113, 7]);
        let reply = Response::Pcp(controlled::pcp_response(&reply).unwrap());
        assert!(policy.confirm(token, reply, binding, now));
        token
    }

    #[test]
    fn an_expired_http_scope_never_takes_another_protocol_record() {
        let now = Instant::now();
        let (mut state, _sender) = state_at(now);
        let token = granted_pcp(&mut state.policy, now);
        // The same number holds a minted HTTP tombstone with no UPnP record behind it.
        state.http_scopes.insert(token.socket, add_attempt(now));
        let later = now + Duration::from_secs(u64::from(super::super::UPNP_LEASE_SECS));
        state.prune(later);
        assert!(state.http_scopes.is_empty(), "the tombstone expired");
        // The PCP owner keeps its cleanup right across that expiry.
        assert!(state.policy.cleanup_with_scope(
            Purpose::Cleanup {
                internal_port: 47817,
                external_port: 4242,
                nonce: Some([7; 12]),
            },
            Request::Pcp(PcpRequestView::Map {
                client_ip: Ipv4Addr::new(11, 0, 0, 1),
                nonce: [7; 12],
                internal_port: 47817,
                suggested_external_port: 0,
                suggested_external_ip: Ipv4Addr::UNSPECIFIED,
                lifetime: 0,
            }),
            later,
            Some(token.socket),
        ));
    }

    #[test]
    fn only_a_fresh_post_add_proof_grants_and_publishes() {
        let now = Instant::now();
        let (mut state, _sender) = state_at(now);
        let mesh = Ipv4Addr::new(11, 0, 0, 1);
        let scope = state.mint().unwrap();
        assert!(upnp_begin(&mut state, scope, Some(49_152), now));
        assert!(state.policy.upnp_sent(scope, now));
        // A renewal carries the confirmed anchor copied into `expect`, so its own prescan can
        // prove the old tuple before this Add goes out.
        let mut attempt = add_attempt(now);
        attempt.expect = Some(Expect {
            description: "pm-0123456789abcdef".into(),
            internal_port: 47817,
            internal_client: mesh,
            external: 49_152,
        });
        attempt.observe(&scanned("pm-0123456789abcdef"), mesh, now);
        assert!(
            attempt.proof.is_some(),
            "an anchored prescan proves the old tuple"
        );
        state.http_scopes.insert(scope, attempt);
        // That proof predates the Add response, so it cannot grant.
        state.publish(scope, Purpose::Live, now);
        assert!(state.visible.is_none(), "a prescan proof cannot grant");
        let granted_at = now + Duration::from_secs(1);
        state.http_scopes.get_mut(&scope).unwrap().granted = Some((49_152, granted_at));
        state.publish(scope, Purpose::Live, granted_at);
        assert!(
            state.visible.is_none(),
            "the prescan proof predates the Add response"
        );
        // The post-Add scan proves it again; now the fact may be published.
        let proven = granted_at + Duration::from_secs(1);
        state.http_scopes.get_mut(&scope).unwrap().observe(
            &scanned("pm-0123456789abcdef"),
            mesh,
            proven,
        );
        state.publish(scope, Purpose::Live, proven);
        let fact = state.visible.expect("a proven grant publishes");
        assert_eq!(fact.token.socket, scope);
        assert_eq!(fact.protocol, Protocol::UpnpSsdp);
        assert_eq!(
            fact.external,
            SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 7), 49_152)
        );
        assert!(state.owns_fact(fact, proven));
        assert!(fact.matches_origin(Some(scope), Protocol::UpnpSsdp, fact.external));
        // A mismatching scan never becomes a proof.
        let mut other = add_attempt(now);
        other.observe(&scanned("someone-else"), mesh, proven);
        assert!(other.proof.is_none());
        let mut wrong_tuple = add_attempt(now);
        let mut foreign = scanned("pm-0123456789abcdef");
        foreign.remote_host = "198.51.100.1".into();
        wrong_tuple.observe(&foreign, mesh, proven);
        assert!(wrong_tuple.proof.is_none());
        // 5s is a gate, not the ownership window: the record itself lasts one lease.
        let record = state
            .policy
            .records
            .iter()
            .find(|record| record.token.socket == scope)
            .expect("the granted record is still here");
        assert_eq!(
            record.expires,
            now + Duration::from_secs(u64::from(super::super::UPNP_LEASE_SECS))
        );
    }

    #[test]
    fn a_first_creation_grants_only_after_its_own_post_add_scan() {
        let now = Instant::now();
        let (mut state, _sender) = state_at(now);
        let mesh = Ipv4Addr::new(11, 0, 0, 1);
        let scope = state.mint().unwrap();
        assert!(upnp_begin(&mut state, scope, Some(49_152), now));
        assert!(state.policy.upnp_sent(scope, now));
        // With no anchor and no grant the requested port is not an owned tuple, so a scan cannot
        // turn it into one before the Add response names the reserved port.
        let mut attempt = add_attempt(now);
        attempt.observe(&scanned("pm-0123456789abcdef"), mesh, now);
        assert!(
            attempt.proof.is_none(),
            "the requested port cannot stand in for ownership"
        );
        state.http_scopes.insert(scope, attempt);
        state.publish(scope, Purpose::Live, now);
        assert!(state.visible.is_none());
        // The Add response names the reserved port; only then may the postscan prove it.
        let granted_at = now + Duration::from_secs(1);
        state.http_scopes.get_mut(&scope).unwrap().granted = Some((49_152, granted_at));
        let proven = granted_at + Duration::from_secs(1);
        state.http_scopes.get_mut(&scope).unwrap().observe(
            &scanned("pm-0123456789abcdef"),
            mesh,
            proven,
        );
        state.publish(scope, Purpose::Live, proven);
        assert!(
            state.visible.is_some(),
            "the post-Add scan grants a proven entry"
        );
    }

    #[test]
    fn a_proof_older_than_five_seconds_grants_nothing() {
        let now = Instant::now();
        let (mut state, _sender) = state_at(now);
        let mesh = Ipv4Addr::new(11, 0, 0, 1);
        let scope = state.mint().unwrap();
        assert!(upnp_begin(&mut state, scope, Some(49_152), now));
        assert!(state.policy.upnp_sent(scope, now));
        let mut attempt = add_attempt(now);
        attempt.granted = Some((49_152, now));
        attempt.observe(&scanned("pm-0123456789abcdef"), mesh, now);
        state.http_scopes.insert(scope, attempt);
        // Five seconds is the furthest a proof may travel into the future decision.
        state.publish(scope, Purpose::Live, now + Duration::from_secs(5));
        assert!(state.visible.is_some());
        let (mut state, _sender) = state_at(now);
        assert!(upnp_begin(&mut state, scope, Some(49_152), now));
        assert!(state.policy.upnp_sent(scope, now));
        let mut attempt = add_attempt(now);
        attempt.granted = Some((49_152, now));
        attempt.observe(&scanned("pm-0123456789abcdef"), mesh, now);
        state.http_scopes.insert(scope, attempt);
        state.publish(scope, Purpose::Live, now + Duration::from_secs(6));
        assert!(state.visible.is_none(), "a stale proof may not grant");
        assert!(
            !state
                .policy
                .upnp_cleanable(scope, 49_152, now + Duration::from_secs(6))
        );
    }

    #[test]
    fn add_and_delete_arguments_come_from_decoded_xml_only() {
        let mesh = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 1), 47817);
        let add = [
            ("NewProtocol", "UDP"),
            ("NewInternalClient", "11.0.0.1"),
            ("NewInternalPort", "47817"),
            ("NewExternalPort", "49152"),
            ("NewLeaseDuration", "60"),
            ("NewPortMappingDescription", "pm-a&amp;b"),
        ];
        let facts =
            add_facts(&soap("AddPortMapping", &add), mesh).expect("the mesh tuple is accepted");
        assert_eq!(facts.internal_port, 47817);
        assert_eq!(facts.requested, Some(49_152));
        assert_eq!(facts.description, "pm-a&b");
        // The description is compared as decoded text, never as escaped wire bytes.
        assert_ne!(facts.description, "pm-a&amp;b");
        let mutate = |name: &str, value: &str| {
            let mut fields = add.to_vec();
            fields.iter_mut().find(|entry| entry.0 == name).unwrap().1 = value;
            soap("AddPortMapping", &fields)
        };
        for (name, value) in [
            ("NewProtocol", "TCP"),
            ("NewInternalClient", "11.0.0.2"),
            ("NewInternalPort", "47816"),
            ("NewExternalPort", "0"),
            // The controlled profile accepts exactly the 60s lease it accounts for.
            ("NewLeaseDuration", "0"),
            ("NewLeaseDuration", "5"),
            ("NewLeaseDuration", "59"),
            ("NewLeaseDuration", "61"),
            ("NewPortMappingDescription", ""),
        ] {
            assert!(
                add_facts(&mutate(name, value), mesh).is_none(),
                "{name}={value} must be refused"
            );
        }
        let long = "x".repeat(65);
        assert!(add_facts(&mutate("NewPortMappingDescription", &long), mesh).is_none());
        let missing = add
            .iter()
            .copied()
            .filter(|entry| entry.0 != "NewPortMappingDescription")
            .collect::<Vec<_>>();
        assert!(add_facts(&soap("AddPortMapping", &missing), mesh).is_none());
        // A repeated argument is ambiguous, so the whole request is refused.
        let repeated = soap(
            "AddPortMapping",
            &[("NewProtocol", "UDP"), ("NewProtocol", "UDP")],
        );
        assert!(add_facts(&repeated, mesh).is_none());

        // Deletion reads only the body tuple and never requires the Add-only arguments.
        let delete = [
            ("NewExternalPort", "49152"),
            ("NewProtocol", "UDP"),
            ("NewRemoteHost", ""),
        ];
        assert_eq!(
            delete_tuple(&soap("DeletePortMapping", &delete)),
            Some(49_152)
        );
        let minimal = [("NewExternalPort", "49152"), ("NewProtocol", "UDP")];
        assert_eq!(
            delete_tuple(&soap("DeletePortMapping", &minimal)),
            Some(49_152)
        );
        let remote = [
            ("NewExternalPort", "49152"),
            ("NewProtocol", "UDP"),
            ("NewRemoteHost", "198.51.100.1"),
        ];
        assert_eq!(delete_tuple(&soap("DeletePortMapping", &remote)), None);
        let tcp = [("NewExternalPort", "49152"), ("NewProtocol", "TCP")];
        assert_eq!(delete_tuple(&soap("DeletePortMapping", &tcp)), None);
        let zero = [("NewExternalPort", "0"), ("NewProtocol", "UDP")];
        assert_eq!(delete_tuple(&soap("DeletePortMapping", &zero)), None);

        // A scan names exactly one index; the header action is extracted from the Soapaction form.
        assert!(scan_index(&soap(
            "GetGenericPortMappingEntry",
            &[("NewPortMappingIndex", "0")]
        )));
        assert!(!scan_index(&soap("GetGenericPortMappingEntry", &[])));
        assert!(!scan_index(&soap(
            "GetGenericPortMappingEntry",
            &[("NewPortMappingIndex", "many")]
        )));
        let headers = [
            (
                "Soapaction".to_string(),
                "\"urn:schemas-upnp-org:service:WANIPConnection:1#AddPortMapping\"".to_string(),
            ),
            ("Content-Type".to_string(), "text/xml".to_string()),
        ];
        assert_eq!(action_header(&headers), Some("AddPortMapping"));
    }

    #[test]
    fn soap_replies_report_faults_and_refuse_ambiguous_or_oversized_bodies() {
        let fault = br#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>Invalid Args</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>718</errorCode><errorDescription>ConflictInMappingEntry</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>"#;
        assert_eq!(
            controlled::inspect_soap_response(fault, "AddAnyPortMappingResponse"),
            Err(controlled::SoapError::Fault(718))
        );
        let reply = br#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:AddAnyPortMappingResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewReservedPort>49152</NewReservedPort></u:AddAnyPortMappingResponse></s:Body></s:Envelope>"#;
        let message = controlled::inspect_soap_response(reply, "AddAnyPortMappingResponse")
            .expect("the named action is decoded");
        assert_eq!(message.action(), "AddAnyPortMappingResponse");
        assert_eq!(message.field("NewReservedPort").unwrap(), Some("49152"));
        // Two Body actions, or an action the caller did not name, are refusals.
        let two = br#"<Envelope><Body><A/><B/></Body></Envelope>"#;
        assert_eq!(
            controlled::inspect_soap_request(two),
            Err(controlled::SoapError::Invalid)
        );
        assert_eq!(
            controlled::inspect_soap_response(reply, "AddPortMappingResponse"),
            Err(controlled::SoapError::Invalid)
        );
        // The shared bounded parser keeps its size limit.
        let oversized = format!(
            "<Envelope><Body><A>{}</A></Body></Envelope>",
            "x".repeat(1024 * 1024)
        );
        assert_eq!(
            controlled::inspect_soap_request(oversized.as_bytes()),
            Err(controlled::SoapError::Invalid)
        );
    }

    #[test]
    fn http_deadline_is_one_absolute_budget_for_connect_and_every_byte() {
        let now = Instant::now();
        let cleanup = Purpose::Cleanup {
            internal_port: 47817,
            external_port: 49_152,
            nonce: None,
        };
        // Cleanup ignores both member deadlines and never exceeds its own 2s budget.
        assert_eq!(
            http_deadline(now, cleanup, Duration::from_secs(10), None),
            Some(now + Duration::from_secs(2))
        );
        // The permit's remaining lease wins when it is shorter.
        assert_eq!(
            http_deadline(now, cleanup, Duration::from_millis(500), None),
            Some(now + Duration::from_millis(500))
        );
        // Live is bounded by 5s, the permit and both member deadlines.
        assert_eq!(
            http_deadline(
                now,
                Purpose::Live,
                Duration::from_secs(10),
                Some(fence_at(now))
            ),
            Some(now + Duration::from_secs(5))
        );
        let tight = MemberFence {
            deadline: now + Duration::from_secs(3),
            management_deadline: Some(now + Duration::from_secs(2)),
            ..fence_at(now)
        };
        assert_eq!(
            http_deadline(now, Purpose::Live, Duration::from_secs(10), Some(tight)),
            Some(now + Duration::from_secs(2))
        );
        // Live without a verified member floor has no deadline to offer.
        assert_eq!(
            http_deadline(now, Purpose::Live, Duration::from_secs(10), None),
            None
        );
    }

    #[test]
    fn an_over_budget_exchange_reservation_never_reaches_the_syscall() {
        let budget = metadata_budget(32, 2);
        let mut attempted = false;
        let error = budget
            .with_write_budget(33, || {
                attempted = true;
                Ok(0)
            })
            .unwrap_err();
        assert!(matches!(
            error,
            bee_core::Error::Transport(bee_core::TransportError::NativeRateLimited)
        ));
        assert!(!attempted, "the syscall must not run without a reservation");
        // A read that exceeds the shared budget closes the capability, as the adapter does.
        assert!(budget.charge_bytes(33).is_err());
        budget.close();
        assert!(budget.check().is_err());
    }

    // ---- real loopback TCP and the real codec, no HostPermit and no HttpStream boundary ----
    //
    // `HttpStream` owns a `HostPermit`, which this module cannot build, so these cases stop at the
    // kernel facts a boundary rule would have to read. They are NOT a Host boundary repro and they
    // do not claim the ENOTCONN defect is fixed.

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    // One real loopback connection plus a duplicate descriptor for the kernel readbacks.
    fn loopback_client(server: SocketAddr) -> (std::net::TcpStream, std::net::TcpStream) {
        let client = std::net::TcpStream::connect(server).unwrap();
        client.set_nonblocking(true).unwrap();
        let observer = client.try_clone().unwrap();
        (client, observer)
    }

    // Serves exactly one request, writes `response`, then closes or waits for `hold` to drop.
    fn serve_one(
        listener: std::net::TcpListener,
        response: Vec<u8>,
        hold: Option<std::sync::mpsc::Receiver<()>>,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            let (mut connection, _) = listener.accept().unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0; 1];
                assert_eq!(io::Read::read(&mut connection, &mut byte).unwrap(), 1);
                head.push(byte[0]);
            }
            io::Write::write_all(&mut connection, &response).unwrap();
            if let Some(hold) = hold {
                let _ = hold.recv_timeout(Duration::from_secs(1));
            }
        })
    }

    fn get_request(target: SocketAddr) -> HttpRequest {
        HttpRequest {
            target,
            method: Method::Get,
            path_and_query: "/rootDesc.xml".into(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    // A body with its declared length, so the codec ends on the length rather than on EOF.
    fn reply(body: &str, close: bool) -> Vec<u8> {
        let connection = if close { "close" } else { "keep-alive" };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: {connection}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    // SO_COOKIE identifies this socket, not its network namespace, and never changes for its life.
    fn socket_cookie(fd: RawFd) -> u64 {
        let mut cookie = 0u64;
        let mut length = std::mem::size_of::<u64>() as libc::socklen_t;
        // SAFETY: cookie is writable for the advertised length and the fd is owned by the caller.
        let result = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_COOKIE,
                std::ptr::from_mut(&mut cookie).cast(),
                &mut length,
            )
        };
        assert_eq!(result, 0, "SO_COOKIE: {}", io::Error::last_os_error());
        assert_eq!(length as usize, std::mem::size_of::<u64>());
        assert_ne!(cookie, 0);
        cookie
    }

    // A: a complete Content-Length reply is a real codec success. The peer readback is taken
    // where the boundary takes it, right after the codec returns: if the codec already retired the
    // peer that is recorded and no shutdown is fabricated, otherwise this test performs the real
    // SHUT_WR. Either way the ENOTCONN below is a fresh, bounded kernel read.
    #[test]
    fn codec_complete_reply_succeeds_and_the_closed_peer_read_is_enotconn() {
        let body = "<root><specVersion>1</specVersion></root>";
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let target = listener.local_addr().unwrap();
        let server = serve_one(listener, reply(body, true), None);
        let (client, observer) = loopback_client(target);
        assert_eq!(observer.peer_addr().unwrap(), target);
        let local_before = observer.local_addr().unwrap();
        assert_ne!(local_before.port(), 0);
        // Both duplicates are the same socket, so they must answer with one cookie.
        let cookie = socket_cookie(observer.as_raw_fd());
        assert_eq!(socket_cookie(client.as_raw_fd()), cookie);
        let bytes = block_on(async move {
            let mut stream = tokio::net::TcpStream::from_std(client).unwrap();
            http_with_io(
                &mut stream,
                get_request(target),
                tokio::time::Instant::now() + Duration::from_secs(2),
            )
            .await
            .expect("a complete Content-Length reply is a codec success")
        });
        assert_eq!(
            bytes,
            body.as_bytes(),
            "the whole declared body must arrive"
        );
        assert_eq!(
            Sha256::digest(bytes.as_slice()),
            Sha256::digest(body.as_bytes())
        );
        server.join().unwrap();
        let retired_by_codec = match observer.peer_addr() {
            Ok(peer) => {
                assert_eq!(
                    peer, target,
                    "an open peer must still be the declared target"
                );
                // The codec left the write half open, so this test performs the real SHUT_WR.
                // SAFETY: the descriptor belongs to `observer` and shutdown takes no pointers.
                assert_eq!(
                    unsafe { libc::shutdown(observer.as_raw_fd(), libc::SHUT_WR) },
                    0
                );
                false
            }
            // The codec already retired the peer: record it, never fabricate a second shutdown.
            Err(error) if error.raw_os_error() == Some(libc::ENOTCONN) => true,
            Err(error) => panic!("the peer readback failed before ENOTCONN: {error}"),
        };
        // One bounded, read-only wait; nothing here writes the errno, the kernel supplies it.
        let deadline = Instant::now() + Duration::from_secs(1);
        let error = loop {
            match observer.peer_addr() {
                Ok(peer) => assert_eq!(peer, target, "a live peer must still be the target"),
                Err(error) => break error,
            }
            assert!(
                Instant::now() < deadline,
                "the peer stayed readable for over one second"
            );
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(
            error.kind(),
            io::ErrorKind::NotConnected,
            "codec_already_retired={retired_by_codec}"
        );
        assert_eq!(error.raw_os_error(), Some(libc::ENOTCONN));
        // Real values for the safety fix. The cookie must survive: a replaced fd would change it.
        let local_after = observer.local_addr().unwrap();
        let cookie_after = socket_cookie(observer.as_raw_fd());
        assert_eq!(
            cookie_after, cookie,
            "the same socket must answer: local before {local_before}, after {local_after}"
        );
        // Whether the closed socket kept its local port and address is recorded here instead of
        // asserted: the fix has to decide on that kernel fact, and this test must not assume it.
        eprintln!(
            "codec peer_close local_before={local_before} local_after={local_after} \
             cookie_before={cookie} cookie_after={cookie_after} \
             codec_already_retired={retired_by_codec}"
        );
    }

    // B: the same reply on a connection the server keeps open leaves the peer readable, so the
    // strict comparison still has a peer to compare.
    #[test]
    fn codec_an_open_connection_keeps_the_peer_readable() {
        let body = "<root><device/></root>";
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let target = listener.local_addr().unwrap();
        let (release, hold) = std::sync::mpsc::channel();
        let server = serve_one(listener, reply(body, false), Some(hold));
        let (client, observer) = loopback_client(target);
        let cookie = socket_cookie(observer.as_raw_fd());
        let bytes = block_on(async move {
            let mut stream = tokio::net::TcpStream::from_std(client).unwrap();
            http_with_io(
                &mut stream,
                get_request(target),
                tokio::time::Instant::now() + Duration::from_secs(2),
            )
            .await
            .expect("a complete Content-Length reply is a codec success")
        });
        assert_eq!(bytes, body.as_bytes());
        assert_eq!(
            observer.peer_addr().unwrap(),
            target,
            "an open peer stays readable"
        );
        assert_eq!(socket_cookie(observer.as_raw_fd()), cookie);
        assert_ne!(observer.local_addr().unwrap().port(), 0);
        release.send(()).unwrap();
        server.join().unwrap();
    }

    // C: a body shorter than its declared length stays a codec error; no boundary rule may turn it
    // into a success.
    #[test]
    fn codec_a_truncated_body_is_a_codec_error() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: 64\r\nConnection: close\r\n\r\npartial"
            .to_vec();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let target = listener.local_addr().unwrap();
        let server = serve_one(listener, response, None);
        let (client, _observer) = loopback_client(target);
        let error = block_on(async move {
            let mut stream = tokio::net::TcpStream::from_std(client).unwrap();
            http_with_io(
                &mut stream,
                get_request(target),
                tokio::time::Instant::now() + Duration::from_secs(2),
            )
            .await
            .expect_err("a short body stays a codec error")
        });
        assert_eq!(
            error.kind(),
            io::ErrorKind::Other,
            "the codec wraps its own short read: {error:?}"
        );
        server.join().unwrap();
    }

    // D: a socket bound to a nonzero port and never connected also reads ENOTCONN, so the errno
    // alone cannot mean "the peer closed normally"; its identity is a different socket.
    #[test]
    fn codec_a_bound_unconnected_socket_shares_enotconn_without_an_exchange() {
        use std::os::fd::FromRawFd;
        // SAFETY: a fresh descriptor with no pointer arguments; its ownership moves into the stream.
        let fd = unsafe {
            libc::socket(
                libc::AF_INET,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        assert!(fd >= 0, "socket: {}", io::Error::last_os_error());
        // SAFETY: fd was just created and is not owned anywhere else.
        let socket = unsafe { std::net::TcpStream::from_raw_fd(fd) };
        let address = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
            },
            sin_zero: [0; 8],
        };
        // SAFETY: address is a live sockaddr_in of this socket's family with its exact length.
        let bound = unsafe {
            libc::bind(
                socket.as_raw_fd(),
                std::ptr::from_ref(&address).cast(),
                std::mem::size_of_val(&address) as libc::socklen_t,
            )
        };
        assert_eq!(bound, 0, "bind: {}", io::Error::last_os_error());
        let local = socket.local_addr().unwrap();
        assert_ne!(local.port(), 0);
        assert_eq!(
            socket.peer_addr().unwrap_err().raw_os_error(),
            Some(libc::ENOTCONN)
        );
        // A connected socket in the same process is a different socket, so it has its own cookie.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (_, connected) = loopback_client(listener.local_addr().unwrap());
        assert_ne!(
            socket_cookie(socket.as_raw_fd()),
            socket_cookie(connected.as_raw_fd())
        );
        let error = block_on(async move {
            let mut stream = tokio::net::TcpStream::from_std(socket).unwrap();
            http_with_io(
                &mut stream,
                get_request(local),
                tokio::time::Instant::now() + Duration::from_millis(300),
            )
            .await
            .expect_err("an unconnected stream cannot complete an exchange")
        });
        assert_ne!(
            error.kind(),
            io::ErrorKind::TimedOut,
            "an unconnected stream must fail instead of hanging: {error:?}"
        );
    }

    // E: the peer readback of a connection to another listener is not the declared target, so the
    // strict comparison takes the refusal branch instead of passing.
    #[test]
    fn codec_a_peer_readback_that_differs_from_the_target_is_not_the_target() {
        let actual = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let declared = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let target = declared.local_addr().unwrap();
        let (_, observer) = loopback_client(actual.local_addr().unwrap());
        assert_eq!(observer.peer_addr().unwrap(), actual.local_addr().unwrap());
        assert_ne!(observer.peer_addr().unwrap(), target);
    }

    // ---- the production connection identity, still without a HostPermit ----

    // One runtime the stream stays registered with across the separate awaited steps.
    fn current_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    // Case A: the whole reply is a codec success, and the production identity decides the
    // rest: live I/O keeps refusing the retired peer, and only completion accepts it.
    #[test]
    fn codec_completion_accepts_a_retired_peer_that_live_io_still_refuses() {
        let body = "<root><specVersion>1</specVersion></root>";
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let target = listener.local_addr().unwrap();
        let server = serve_one(listener, reply(body, true), None);
        let (client, observer) = loopback_client(target);
        let local_before = observer.local_addr().unwrap();
        let cookie_before = socket_cookie(observer.as_raw_fd());
        let runtime = current_runtime();
        let mut stream = runtime
            .block_on(async move { tokio::net::TcpStream::from_std(client) })
            .unwrap();
        let identity = StreamIdentity::capture(&stream, target)
            .expect("a connected socket produces the identity connect established");
        assert!(identity.local_matches(local_before));
        let bytes = runtime
            .block_on(http_with_io(
                &mut stream,
                get_request(target),
                tokio::time::Instant::now() + Duration::from_secs(2),
            ))
            .expect("a complete Content-Length reply is a codec success");
        assert_eq!(
            bytes,
            body.as_bytes(),
            "the whole declared body must arrive"
        );
        assert_eq!(
            Sha256::digest(bytes.as_slice()),
            Sha256::digest(body.as_bytes())
        );
        server.join().unwrap();
        // Read the real peer state first: the codec may already have retired the peer, and only
        // when it did not does this test write the FIN itself.
        if stream.peer_addr().is_ok() {
            let deadline = Instant::now() + Duration::from_secs(1);
            let mut reader = &observer;
            loop {
                let mut buffer = [0; 8];
                match io::Read::read(&mut reader, &mut buffer) {
                    Ok(0) => break,
                    Ok(read) => panic!("the codec left {read} unread body bytes"),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => panic!("{error}"),
                }
                assert!(Instant::now() < deadline, "the peer FIN never arrived");
                std::thread::sleep(Duration::from_millis(5));
            }
            // SAFETY: the descriptor belongs to `observer` and shutdown takes no pointers.
            assert_eq!(
                unsafe { libc::shutdown(observer.as_raw_fd(), libc::SHUT_WR) },
                0
            );
        }
        // Live must keep reporting the retired peer; completion may accept exactly it.
        let deadline = Instant::now() + Duration::from_secs(1);
        let error = loop {
            if let Err(error) = identity.live(&stream) {
                break error;
            }
            assert!(Instant::now() < deadline, "live never saw the retired peer");
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(error.kind(), io::ErrorKind::NotConnected);
        assert_eq!(error.raw_os_error(), Some(libc::ENOTCONN));
        identity
            .completed(&stream)
            .expect("a completed connection may be retired");
        // Completion accepts the retirement of this socket, not a new identity.
        assert_eq!(socket_cookie(observer.as_raw_fd()), cookie_before);
        assert!(identity.local_matches(observer.local_addr().unwrap()));
    }

    // Case B: an open peer is still readable, so both the live and the completion rule pass.
    #[test]
    fn codec_an_open_peer_passes_both_live_and_completion() {
        let body = "<root><device/></root>";
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let target = listener.local_addr().unwrap();
        let (release, hold) = std::sync::mpsc::channel();
        let server = serve_one(listener, reply(body, false), Some(hold));
        let (client, observer) = loopback_client(target);
        let cookie = socket_cookie(observer.as_raw_fd());
        let runtime = current_runtime();
        let mut stream = runtime
            .block_on(async move { tokio::net::TcpStream::from_std(client) })
            .unwrap();
        let identity = StreamIdentity::capture(&stream, target).unwrap();
        let bytes = runtime
            .block_on(http_with_io(
                &mut stream,
                get_request(target),
                tokio::time::Instant::now() + Duration::from_secs(2),
            ))
            .expect("a complete Content-Length reply is a codec success");
        assert_eq!(bytes, body.as_bytes());
        identity
            .live(&stream)
            .expect("a live peer still answers the strict readback");
        identity
            .completed(&stream)
            .expect("an open connection also completed its body");
        assert_eq!(socket_cookie(observer.as_raw_fd()), cookie);
        release.send(()).unwrap();
        server.join().unwrap();
    }

    // Case D: a bound but never connected socket has no peer, so it cannot produce an identity.
    #[test]
    fn codec_identity_capture_refuses_a_bound_unconnected_socket() {
        use std::os::fd::FromRawFd;
        // SAFETY: a fresh descriptor with no pointer arguments; its ownership moves into the stream.
        let fd = unsafe {
            libc::socket(
                libc::AF_INET,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        assert!(fd >= 0, "socket: {}", io::Error::last_os_error());
        // SAFETY: fd was just created and is not owned anywhere else.
        let socket = unsafe { std::net::TcpStream::from_raw_fd(fd) };
        let address = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
            },
            sin_zero: [0; 8],
        };
        // SAFETY: address is a live sockaddr_in of this socket's family with its exact length.
        let bound = unsafe {
            libc::bind(
                socket.as_raw_fd(),
                std::ptr::from_ref(&address).cast(),
                std::mem::size_of_val(&address) as libc::socklen_t,
            )
        };
        assert_eq!(bound, 0, "bind: {}", io::Error::last_os_error());
        assert_ne!(socket.local_addr().unwrap().port(), 0);
        let runtime = current_runtime();
        let stream = runtime
            .block_on(async move { tokio::net::TcpStream::from_std(socket) })
            .unwrap();
        let error = StreamIdentity::capture(&stream, "127.0.0.1:9".parse().unwrap()).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENOTCONN));
    }

    // Case E: the capture reads the peer, so a declared target that is not the connected peer
    // fails.
    #[test]
    fn codec_identity_capture_refuses_another_target() {
        let actual = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let declared = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (client, _observer) = loopback_client(actual.local_addr().unwrap());
        let runtime = current_runtime();
        let stream = runtime
            .block_on(async move { tokio::net::TcpStream::from_std(client) })
            .unwrap();
        let error = StreamIdentity::capture(&stream, declared.local_addr().unwrap()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(error.to_string(), "NATIVE_MAPPING_PEER_CHANGED");
    }

    // Case F: one namespace is not one socket. The identity gate reads SO_COOKIE, and the tuple
    // rule is judged on the locals the kernel really reports.
    #[test]
    fn codec_a_replaced_socket_is_refused_even_in_the_same_namespace() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let target = listener.local_addr().unwrap();
        let (first, first_observer) = loopback_client(target);
        let (second, second_observer) = loopback_client(target);
        let runtime = current_runtime();
        let (first, second) = runtime.block_on(async move {
            let first = tokio::net::TcpStream::from_std(first).unwrap();
            let second = tokio::net::TcpStream::from_std(second).unwrap();
            (first, second)
        });
        let identity = StreamIdentity::capture(&first, target).unwrap();
        // Real kernel facts: one namespace, two different sockets.
        let observer = UdpSocket::bind("127.0.0.1:0").unwrap();
        bee_platform::udp::check_socket_namespace_fd(&observer, first.as_fd()).unwrap();
        bee_platform::udp::check_socket_namespace_fd(&observer, second.as_fd()).unwrap();
        assert_ne!(
            bee_platform::udp::socket_cookie(first.as_fd()).unwrap(),
            bee_platform::udp::socket_cookie(second.as_fd()).unwrap()
        );
        let error = identity.completed(&second).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(error.to_string(), "NATIVE_MAPPING_SOCKET_CHANGED");
        // The tuple rule on its own, with really observed locals.
        assert!(identity.local_matches(first_observer.local_addr().unwrap()));
        assert!(!identity.local_matches(second_observer.local_addr().unwrap()));
        identity
            .live(&first)
            .expect("the socket that connected to the target is still the identity");
        // A descriptor that is not a socket is never accepted as one.
        let file = std::fs::File::open("/proc/thread-self/status").unwrap();
        assert!(bee_platform::udp::socket_cookie(file.as_fd()).is_err());
    }
}
