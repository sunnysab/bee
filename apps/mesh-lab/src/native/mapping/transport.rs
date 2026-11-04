//! Prepared Native UDP transport. The Node scope and fixture gates remain closed.
use super::{MemberFence, Policy, Request, Response, Token, UpnpRequestView};
use crate::permit::HostPermit;
use mesh_core::native::{ConnectionLease, MappingProtocol, Protocol as Transport};
use portmapper::controlled::{
    self, HttpRequest, InspectError, IoFuture, NatPmpRequestView, NatPmpResponseView,
    PcpRequestView, PcpResponseView, Protocol, Purpose, http_with_io,
};
use portmapper::{BindingState, Config, GatewayBinding};
use std::ffi::CString;
use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::{
    Arc, Mutex, MutexGuard, Weak,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, Instant};

/// One IGD HTTP exchange must finish inside the same order of magnitude as a mapping attempt.
const HTTP_TIMEOUT_SECS: u64 = 5;
use tokio::io::unix::AsyncFd;
use tokio::sync::watch;

fn deny(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}
fn core_error(error: mesh_core::Error) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, error)
}

// The outer adapter must establish HostPermit, FD, member, binding and peer authority first.
fn receive(
    permit: &mesh_core::native::NativePermit,
    socket: &UdpSocket,
    bytes: &mut [u8],
) -> io::Result<(usize, Option<SocketAddrV4>)> {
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
    if let Err(error) = permit.charge_datagram(read) {
        // The packet is already consumed; terminate instead of accepting uncharged retries.
        permit.close();
        return Err(core_error(error));
    }
    let source = (length as usize == std::mem::size_of_val(&address)
        && address.sin_family == libc::AF_INET as libc::sa_family_t)
        .then(|| {
            SocketAddrV4::new(
                Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()),
                u16::from_be(address.sin_port),
            )
        });
    Ok((read, source))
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

/// Reads one SOAP argument out of an IGD request body. The factory only needs the two ports that
/// name the mapping; everything else about the action is the client library's business.
fn soap_port(body: &[u8], tag: &str) -> Option<u16> {
    let text = std::str::from_utf8(body).ok()?;
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = text.find(&open)? + open.len();
    let end = text[start..].find(&close)? + start;
    text[start..end].trim().parse().ok()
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
    node: mesh_core::NodeId,
    version: u64,
) -> bool {
    let now = Instant::now();
    view.active()
        && member.current_at(now)
        && member.m8_head == view.state.head()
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
    socket_serial: u64,
    operation_serial: u64,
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
                        (Request::Pcp(_), Protocol::Pcp) | (Request::Pmp(_), Protocol::NatPmp)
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
                .m8_deadline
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
            portmapper::MappingProtocol::Upnp => return None,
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
            .check_mapping_target(protocol_grant, Transport::Udp, self.inner.target_for(protocol))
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
        let socket = UdpSocket::from(super::super::udp_fd(false)?);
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
            phase: Mutex::new(Phase::Idle),
        }))
    }
    /// One IGD HTTP exchange. The datagram path records UDP wire bytes; this path has none, so it
    /// opens its own record from the SOAP tuple and matches cleanup against it.
    ///
    /// `_scope` is only accepted here: this slice keeps the existing HTTP behavior, so the mapping
    /// scope is not checked, charged or recorded yet. The full controlled HTTP path (per-action
    /// checks, budgets, device/namespace pinning, deadline and ownership proof) is the next slice,
    /// and until then NativeUPnP must not be reported as available.
    fn http<'a>(
        &'a self,
        binding: &'a GatewayBinding,
        purpose: Purpose,
        request: HttpRequest,
        _scope: Option<u64>,
    ) -> IoFuture<'a, Vec<u8>> {
        Box::pin(async move {
            if binding != &self.inner.binding {
                return Err(deny("NATIVE_MAPPING_BINDING_MISMATCH"));
            }
            self.inner.observed_mesh()?;
            self.inner
                .permit
                .core()
                .check_mapping_target(MappingProtocol::Upnp, Transport::Tcp, request.target)
                .map_err(core_error)?;
            let now = Instant::now();
            // The guard must not live across the HTTP await.
            {
                let mut state = self.inner.state()?;
                match purpose {
                    Purpose::Live => {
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
                        // Only an action that asks for a mapping owns a record; a bare address query
                        // stays a discovery read.
                        if let (Some(internal_port), Some(external_port)) = (
                            soap_port(&request.body, "NewInternalPort"),
                            soap_port(&request.body, "NewExternalPort"),
                        ) {
                            let socket = state.serial(true)?;
                            let operation = state.serial(true)?;
                            let current = state.binding();
                            if state
                                .policy
                                .begin(
                                    socket,
                                    operation,
                                    Request::Upnp(UpnpRequestView::Map {
                                        internal_port,
                                        external_port,
                                    }),
                                    current,
                                    now,
                                )
                                .is_none()
                            {
                                return Err(deny("NATIVE_MAPPING_HTTP_DENIED"));
                            }
                        }
                    }
                    Purpose::Cleanup { .. } => {
                        let Purpose::Cleanup {
                            internal_port,
                            external_port,
                            ..
                        } = purpose
                        else {
                            unreachable!("matched above");
                        };
                        if !state.policy.cleanup_with_scope(
                            purpose,
                            Request::Upnp(UpnpRequestView::Map {
                                internal_port,
                                external_port,
                            }),
                            now,
                            None,
                        ) {
                            return Err(deny("NATIVE_MAPPING_CLEANUP_DENIED"));
                        }
                    }
                }
            }
            let _connection = self
                .inner
                .permit
                .core()
                .acquire_connection()
                .map_err(core_error)?;
            let socket = tokio::net::TcpSocket::new_v4()?;
            socket.bind(std::net::SocketAddr::from((*self.inner.mesh.ip(), 0)))?;
            let stream = socket.connect(request.target).await?;
            http_with_io(
                stream,
                request,
                tokio::time::Instant::now() + Duration::from_secs(HTTP_TIMEOUT_SECS),
            )
            .await
        })
    }
}
impl Datagram {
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
        self.current(&mut state, self.protocol != Protocol::UpnpSsdp)?;
        let now = Instant::now();
        let duration = if self.purpose == Purpose::Live {
            Duration::from_secs(10)
        } else {
            Duration::from_secs(2)
        };
        let mut deadline = now
            .checked_add(duration.min(self.inner.permit.core().remaining().map_err(core_error)?))
            .ok_or_else(|| deny("NATIVE_MAPPING_DEADLINE"))?;
        if self.purpose == Purpose::Live {
            let member = state
                .policy
                .fence
                .ok_or_else(|| deny("NATIVE_MAPPING_NOT_CURRENT"))?;
            deadline = deadline.min(member.deadline);
            if let Some(m8) = member.m8_deadline {
                deadline = deadline.min(m8);
            }
        }
        Ok(deadline.into())
    }
    fn try_send(&self, bytes: &[u8]) -> io::Result<usize> {
        let mut state = self.inner.state()?;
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
        self.current(&mut state, false)?;
        let (read, source) = receive(self.inner.permit.core(), self.socket.get_ref(), bytes)?;
        let source = source.ok_or_else(|| deny("NATIVE_MAPPING_REPLY_SOURCE_OR_LENGTH"))?;
        if read > bytes.len() || *source.ip() != self.inner.binding.gateway_addr {
            return Err(deny("NATIVE_MAPPING_REPLY_SOURCE_OR_LENGTH"));
        }
        Ok((read, SocketAddr::V4(source)))
    }
    fn try_recv(&self, bytes: &mut [u8]) -> io::Result<usize> {
        let mut state = self.inner.state()?;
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
        let (read, source) = receive(self.inner.permit.core(), self.socket.get_ref(), bytes)?;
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
        self.current(&mut state, false)?;
        self.socket.get_ref().local_addr()
    }
    fn connect(&self, target: SocketAddr) -> io::Result<()> {
        let mut state = self.inner.state()?;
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

    // Pure Core metadata, not a HostPermit or Native FD/fixture authorization.
    fn metadata_budget(bytes: u64, control: u16) -> mesh_core::native::NativePermit {
        use mesh_core::native::{
            Endpoint, Group, Host, HostBinding, Interface, Limits, Listener, NativePermit, Pins,
            Source, Spec,
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let address: SocketAddr = "192.0.2.1:4000".parse().unwrap();
        let spec = Spec {
            network_id: [1; 32],
            local_node_id: mesh_core::identity::node_id(&[7; 32]),
            pins: Pins {
                source: [2; 32],
                review: [3; 32],
                authorization: [4; 32],
            },
            created_at: now - 1,
            expires_at: now + 60,
            hosts: vec![HostBinding {
                host: Host::Local,
                public_key: [7; 32],
                group: Group::Local,
            }],
            interfaces: vec![Interface {
                name: "eth0".into(),
                index: 2,
                addresses: vec![address.ip()],
            }],
            allowed_endpoints: vec![Endpoint {
                host: Host::Local,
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
            cleanup_id: [5; 16],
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
        let size = if control_exhausted { 1 } else { 64 };
        sender.send(&vec![7; size]).unwrap();
        sender.send(&[9]).unwrap();
        let mut buffer = [0; 8];
        assert!(receive(&budget, &receiver, &mut buffer).is_err());
        assert!(
            budget.check().is_err(),
            "consumed over-budget receive must close the shared capability"
        );
        assert!(budget.acquire_connection().is_err());
        assert!(receive(&budget, &receiver, &mut buffer).is_err());
        assert_eq!(receiver.recv(&mut buffer).unwrap(), 1);
        assert_eq!(
            buffer[0], 9,
            "closed capability must leave the next packet queued"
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
    fn received_length_and_control_are_charged_as_one_budget_attempt() {
        let budget = metadata_budget(32, 2);
        let (receiver, sender) = local_pair();
        sender.send(&[7; 8]).unwrap();
        let (read, source) = receive(&budget, &receiver, &mut [0; 16]).unwrap();
        assert_eq!(read, 8);
        assert_eq!(
            source.map(SocketAddr::V4),
            Some(sender.local_addr().unwrap())
        );
        assert!(budget.charge_datagram(25).is_err());
        budget.charge_datagram(24).unwrap();
        assert!(budget.charge_datagram(0).is_err());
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
            m8_head: (1, [1; 32]),
            m8_deadline: Some(now + Duration::from_secs(30)),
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
            m8_head: (1, [1; 32]),
            m8_deadline: Some(now + Duration::from_secs(30)),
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
}
