//! Pure native-test facts and shared capabilities; no sockets or OS attestation.
//!
//! The caller must independently establish the protected provenance of `authority`.
//! Metadata is not a capability, and this module does not grant Mesh membership.
use crate::{Error, NetworkId, NodeId, Result, identity::node_id};
#[cfg(feature = "isolated-kernel-fixture")]
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod mapping;
pub use mapping::{FIXTURE_UPNP_PORTS, GatewayMapping, MappingProtocol};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pins {
    pub source: [u8; 32],
    pub review: [u8; 32],
    pub authorization: [u8; 32],
}
/// Longest accepted [`Host`] or [`Group`] label, in bytes.
const LABEL_MAX: usize = 32;

/// Bytes a declared label may contain. Labels are opaque configuration facts, so this is a
/// narrow transport shape, not a list of known hosts or groups.
const fn label_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
}

/// Bounded, validated label storage shared by [`Host`] and [`Group`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Label {
    bytes: [u8; LABEL_MAX],
    len: u8,
}
impl Label {
    fn parse(value: &str, code: &'static str) -> Result<Self> {
        let bytes = value.as_bytes();
        require(
            !bytes.is_empty()
                && bytes.len() <= LABEL_MAX
                && bytes.iter().all(|byte| label_byte(*byte)),
            code,
        )?;
        let mut label = [0; LABEL_MAX];
        label[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            bytes: label,
            len: bytes.len() as u8,
        })
    }
    const fn compile_time(value: &'static str) -> Self {
        let bytes = value.as_bytes();
        if bytes.is_empty() {
            panic!("empty label");
        }
        if bytes.len() > LABEL_MAX {
            panic!("label too long");
        }
        let mut label = [0; LABEL_MAX];
        let mut index = 0;
        while index < bytes.len() {
            if !label_byte(bytes[index]) {
                panic!("invalid label byte");
            }
            label[index] = bytes[index];
            index += 1;
        }
        Self {
            bytes: label,
            len: bytes.len() as u8,
        }
    }
    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes[..usize::from(self.len)]).expect("validated label bytes")
    }
}

/// One declared host label.
///
/// The protected configuration decides which labels exist and which group each one belongs to;
/// this type neither names hosts nor implies a group. It is opaque, bounded and `Copy`, so
/// declaration metadata stays cheap without leaking a fixed personal host list into the core.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Host(Label);
impl Host {
    /// Parse one declared host label; empty, over-long or non-ASCII labels are refused.
    pub fn new(value: &str) -> Result<Self> {
        Label::parse(value, "NATIVE_HOST_LABEL").map(Self)
    }
    /// Compile-time constructor for statically known labels; invalid labels fail the build.
    pub const fn from_static(value: &'static str) -> Self {
        Self(Label::compile_time(value))
    }
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}
impl std::fmt::Debug for Host {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_tuple("Host").field(&self.as_str()).finish()
    }
}
impl std::fmt::Display for Host {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// One declared group label; the protected configuration owns its scope.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Group(Label);
impl Group {
    /// Parse one declared group label; empty, over-long or non-ASCII labels are refused.
    pub fn new(value: &str) -> Result<Self> {
        Label::parse(value, "NATIVE_GROUP_LABEL").map(Self)
    }
    /// Compile-time constructor for statically known labels; invalid labels fail the build.
    pub const fn from_static(value: &'static str) -> Self {
        Self(Label::compile_time(value))
    }
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}
impl std::fmt::Debug for Group {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("Group")
            .field(&self.as_str())
            .finish()
    }
}
impl std::fmt::Display for Group {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct HostBinding {
    pub host: Host,
    pub public_key: [u8; 32],
    pub group: Group,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub index: u32,
    pub addresses: Vec<IpAddr>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Protocol {
    Udp,
    Tcp,
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Endpoint {
    pub host: Host,
    pub protocol: Protocol,
    pub address: SocketAddr,
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Source {
    pub network: IpAddr,
    pub prefix: u8,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listener {
    pub protocol: Protocol,
    pub address: SocketAddr,
    pub sources: Vec<Source>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_connections: u16,
    pub max_bytes_per_second: u64,
    pub control_objects_per_second: u16,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spec {
    pub network_id: NetworkId,
    pub local_node_id: NodeId,
    pub pins: Pins,
    pub created_at: u64,
    pub expires_at: u64,
    pub hosts: Vec<HostBinding>,
    pub interfaces: Vec<Interface>,
    pub allowed_endpoints: Vec<Endpoint>,
    pub listeners: Vec<Listener>,
    pub limits: Limits,
    pub cleanup_id: [u8; 16],
    /// Independently authorized public DHT target metadata; not a socket permission.
    pub public_dht: bool,
    /// Independently authorized dynamic public IPv4 UDP peer metadata.
    pub discovery_peers: bool,
    /// Independent gateway mapping metadata; not an I/O capability.
    pub gateway_mapping: Option<GatewayMapping>,
}

fn require(ok: bool, code: &'static str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Error::Invalid(code))
    }
}
fn usable_ip(ip: IpAddr) -> bool {
    if ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() {
        return false;
    }
    match ip {
        IpAddr::V4(ip) => !ip.is_link_local() && !ip.is_broadcast(),
        IpAddr::V6(ip) => !ip.is_unicast_link_local() && ip.to_ipv4_mapped().is_none(),
    }
}
/// Conservative public DHT target classification, not permission or a reachability guarantee.
pub fn public_dht_target(address: SocketAddrV4) -> bool {
    if address.port() == 0 {
        return false;
    }
    // https://www.iana.org/assignments/iana-ipv4-special-registry/
    // Conservatively reject entire special-use blocks, including globally reachable exceptions.
    let [a, b, c, _] = address.ip().octets();
    !matches!(
        (a, b, c),
        (0 | 10 | 127 | 224..=255, _, _)
            | (100, 64..=127, _)
            | (169, 254, _)
            | (172, 16..=31, _)
            | (192, 0, 0 | 2)
            | (192, 31, 196)
            | (192, 52, 193)
            | (192, 88, 99)
            | (192, 168, _)
            | (192, 175, 48)
            | (198, 18..=19, _)
            | (198, 51, 100)
            | (203, 0, 113)
    )
}

fn usable_socket(address: SocketAddr) -> bool {
    usable_ip(address.ip())
        && address.port() != 0
        && match address {
            SocketAddr::V6(v) => v.scope_id() == 0 && v.flowinfo() == 0,
            _ => true,
        }
}
#[cfg(feature = "isolated-kernel-fixture")]
fn isolated_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v == std::net::Ipv4Addr::LOCALHOST,
        IpAddr::V6(v) => v == std::net::Ipv6Addr::LOCALHOST,
    }
}
/// Only the three jitter-free loopback ports of the isolated joint experiment.
#[cfg(feature = "isolated-kernel-fixture")]
fn isolated_socket(address: SocketAddr) -> bool {
    isolated_ip(address.ip())
        && matches!(address.port(), 47817 | 47819 | 47821)
        && match address {
            SocketAddr::V6(v) => v.scope_id() == 0 && v.flowinfo() == 0,
            _ => true,
        }
}
#[cfg(feature = "isolated-kernel-fixture")]
fn discovery_ip(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v) if matches!(v.octets(), [11, 0, 0, 1..=3]))
}
#[cfg(feature = "isolated-kernel-fixture")]
fn mesh_port(port: u16) -> bool {
    matches!(port, 47817 | 47819 | 47821 | 47900..=47915)
}

/// The isolated DHT remote candidates declared by one layer: UDP endpoints on the isolated testnet
/// DHT ports that belong to a host other than this layer's own node.
///
/// `Endpoint` de-duplicates on the host label too, so the same address may be declared twice under
/// different hosts. That ambiguity is rejected rather than resolved, because otherwise a local
/// source could be re-labelled into a remote target.
#[cfg(feature = "isolated-kernel-fixture")]
fn isolated_remote_candidates(spec: &Spec, topology: Topology) -> Result<Vec<SocketAddrV4>> {
    let mut by_address: BTreeMap<SocketAddrV4, Host> = BTreeMap::new();
    let mut candidates = BTreeSet::new();
    for endpoint in &spec.allowed_endpoints {
        let SocketAddr::V4(address) = endpoint.address else {
            continue;
        };
        if endpoint.protocol != Protocol::Udp || !topology.dht_target(address) {
            continue;
        }
        if by_address.insert(address, endpoint.host).is_some() {
            return Err(Error::Invalid("NATIVE_ISOLATED_DHT_AMBIGUOUS"));
        }
        let local = spec.hosts.iter().any(|host| {
            host.host == endpoint.host && node_id(&host.public_key) == spec.local_node_id
        });
        if !local {
            candidates.insert(address);
        }
    }
    Ok(candidates.into_iter().collect())
}
#[cfg(not(feature = "isolated-kernel-fixture"))]
fn isolated_remote_candidates(_spec: &Spec, _topology: Topology) -> Result<Vec<SocketAddrV4>> {
    Ok(Vec::new())
}
/// Where declared facts may live: `Normal` is the production policy; `Isolated` exists only in a
/// test build and no production constructor can select it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Topology {
    Normal,
    #[cfg(feature = "isolated-kernel-fixture")]
    Isolated,
    #[cfg(feature = "isolated-kernel-fixture")]
    IsolatedDiscovery,
    #[cfg(feature = "isolated-kernel-fixture")]
    IsolatedMapping {
        discovery: bool,
    },
}
impl Topology {
    fn ip(self, ip: IpAddr) -> bool {
        match self {
            Self::Normal => usable_ip(ip),
            #[cfg(feature = "isolated-kernel-fixture")]
            Self::Isolated => isolated_ip(ip),
            #[cfg(feature = "isolated-kernel-fixture")]
            Self::IsolatedDiscovery | Self::IsolatedMapping { .. } => {
                isolated_ip(ip) || discovery_ip(ip)
            }
        }
    }
    fn socket(self, address: SocketAddr) -> bool {
        match self {
            Self::Normal => usable_socket(address),
            #[cfg(feature = "isolated-kernel-fixture")]
            Self::Isolated => isolated_socket(address),
            #[cfg(feature = "isolated-kernel-fixture")]
            Self::IsolatedDiscovery | Self::IsolatedMapping { discovery: true } => {
                self.ip(address.ip())
                    && (mesh_port(address.port()) || (6881..=6883).contains(&address.port()))
                    && match address {
                        SocketAddr::V6(v) => v.scope_id() == 0 && v.flowinfo() == 0,
                        _ => true,
                    }
            }
            #[cfg(feature = "isolated-kernel-fixture")]
            Self::IsolatedMapping { discovery: false } => {
                self.ip(address.ip())
                    && mesh_port(address.port())
                    && match address {
                        SocketAddr::V6(v) => v.scope_id() == 0 && v.flowinfo() == 0,
                        _ => true,
                    }
            }
        }
    }
    #[cfg(feature = "isolated-kernel-fixture")]
    /// The isolated DHT role is an explicit build-authorized capability, never inferred from the
    /// shape of the endpoints a caller happens to declare.
    fn isolated_for(spec: &Spec, isolated_dht: bool) -> Self {
        let discovery = spec.public_dht || spec.discovery_peers || isolated_dht;
        if spec.gateway_mapping.is_some() {
            Self::IsolatedMapping { discovery }
        } else if discovery {
            Self::IsolatedDiscovery
        } else {
            Self::Isolated
        }
    }
    fn dht_target(self, address: SocketAddrV4) -> bool {
        if !public_dht_target(address) || !usable_socket(SocketAddr::V4(address)) {
            return false;
        }
        match self {
            Self::Normal => true,
            #[cfg(feature = "isolated-kernel-fixture")]
            Self::Isolated => false,
            #[cfg(feature = "isolated-kernel-fixture")]
            Self::IsolatedDiscovery | Self::IsolatedMapping { discovery: true } => {
                discovery_ip(IpAddr::V4(*address.ip())) && (6881..=6883).contains(&address.port())
            }
            #[cfg(feature = "isolated-kernel-fixture")]
            Self::IsolatedMapping { discovery: false } => false,
        }
    }
    fn discovery_static_target(self, _address: SocketAddr) -> bool {
        match self {
            #[cfg(feature = "isolated-kernel-fixture")]
            Self::IsolatedDiscovery | Self::IsolatedMapping { .. }
                if discovery_ip(_address.ip()) =>
            {
                mesh_port(_address.port())
            }
            _ => true,
        }
    }
    fn peer_target(self, address: SocketAddrV4) -> bool {
        if !public_dht_target(address) || !usable_socket(SocketAddr::V4(address)) {
            return false;
        }
        match self {
            Self::Normal => true,
            #[cfg(feature = "isolated-kernel-fixture")]
            Self::Isolated => false,
            #[cfg(feature = "isolated-kernel-fixture")]
            Self::IsolatedDiscovery | Self::IsolatedMapping { discovery: true } => {
                discovery_ip(IpAddr::V4(*address.ip())) && mesh_port(address.port())
            }
            #[cfg(feature = "isolated-kernel-fixture")]
            Self::IsolatedMapping { discovery: false } => false,
        }
    }
    #[cfg(feature = "isolated-kernel-fixture")]
    fn is_isolated(self) -> bool {
        matches!(
            self,
            Self::Isolated | Self::IsolatedDiscovery | Self::IsolatedMapping { .. }
        )
    }
    #[cfg(not(feature = "isolated-kernel-fixture"))]
    fn is_isolated(self) -> bool {
        false
    }
}
/// Recorded identity of an isolated namespace pair; metadata only, granting no capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fixture {
    pub host_uid: u32,
    pub userns: u64,
    pub netns: u64,
    pub host_userns: u64,
    pub host_netns: u64,
}
#[cfg(feature = "isolated-kernel-fixture")]
impl Fixture {
    fn valid(&self) -> bool {
        self.host_uid != 0
            && self.userns != 0
            && self.netns != 0
            && self.host_userns != 0
            && self.host_netns != 0
            && self.userns != self.host_userns
            && self.netns != self.host_netns
    }
}
fn ip_bits(ip: IpAddr) -> (u128, u8) {
    match ip {
        IpAddr::V4(v) => (u32::from(v) as u128, 32),
        IpAddr::V6(v) => (u128::from(v), 128),
    }
}
fn mask(bits: u8, prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX >> (128 - prefix) << (bits - prefix)
    }
}
impl Source {
    fn valid(&self) -> bool {
        let (value, bits) = ip_bits(self.network);
        self.prefix <= bits
            && value & mask(bits, self.prefix) == value
            && !matches!(self.network, IpAddr::V6(v) if v.to_ipv4_mapped().is_some())
    }
    fn contains(&self, ip: IpAddr) -> bool {
        let (value, bits) = ip_bits(ip);
        let (network, own_bits) = ip_bits(self.network);
        bits == own_bits && value & mask(bits, self.prefix) == network
    }
    fn subset_of(&self, parent: &Self) -> bool {
        self.prefix >= parent.prefix && parent.contains(self.network)
    }
}
fn validate(spec: &Spec, topology: Topology) -> Result<()> {
    require(
        spec.network_id != [0; 32]
            && spec.local_node_id != [0; 32]
            && spec.pins.source != [0; 32]
            && spec.pins.review != [0; 32]
            && spec.pins.authorization != [0; 32]
            && spec.cleanup_id != [0; 16],
        "NATIVE_ZERO_ID",
    )?;
    let window = if topology.is_isolated() { 90 } else { 900 };
    require(
        spec.expires_at
            .checked_sub(spec.created_at)
            .is_some_and(|v| (1..=window).contains(&v)),
        "NATIVE_WINDOW",
    )?;
    let host_count = if topology.is_isolated() { 3..=3 } else { 1..=4 };
    require(host_count.contains(&spec.hosts.len()), "NATIVE_HOST_COUNT")?;
    let mut names = BTreeSet::new();
    let mut keys = BTreeSet::new();
    for host in &spec.hosts {
        require(
            host.public_key != [0; 32] && names.insert(host.host) && keys.insert(host.public_key),
            "NATIVE_HOST_BINDING",
        )?;
    }
    // An isolated fixture is one physical host wearing several role labels, so every role must
    // stay in the group the protected configuration gave this node's own identity. The group
    // spelling is configuration data; no fixed group name is assumed here.
    let local = spec
        .hosts
        .iter()
        .find(|host| node_id(&host.public_key) == spec.local_node_id)
        .ok_or(Error::Invalid("NATIVE_LOCAL_ID"))?;
    if topology.is_isolated() {
        require(
            spec.hosts.iter().all(|host| host.group == local.group),
            "NATIVE_HOST_BINDING",
        )?;
    }
    let interface_count = if topology.is_isolated() { 1..=1 } else { 1..=4 };
    require(
        interface_count.contains(&spec.interfaces.len()),
        "NATIVE_INTERFACE_COUNT",
    )?;
    let mut names = BTreeSet::new();
    let mut indices = BTreeSet::new();
    let mut addresses = BTreeSet::new();
    for iface in &spec.interfaces {
        require(
            !iface.name.is_empty()
                && iface.name != "."
                && iface.name != ".."
                && iface.name.len() <= 15
                && iface
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
                && !iface
                    .name
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'/')
                && iface.index > 0
                && (!topology.is_isolated() || iface.name == "lo")
                && names.insert(&iface.name)
                && indices.insert(iface.index)
                && (1..=16).contains(&iface.addresses.len()),
            "NATIVE_INTERFACE",
        )?;
        for ip in &iface.addresses {
            require(
                topology.ip(*ip) && addresses.insert(*ip),
                "NATIVE_INTERFACE_ADDRESS",
            )?;
        }
    }
    require(
        (1..=512).contains(&spec.allowed_endpoints.len()),
        "NATIVE_ENDPOINT_COUNT",
    )?;
    let mut endpoints = BTreeSet::new();
    for endpoint in &spec.allowed_endpoints {
        require(
            topology.socket(endpoint.address)
                && (!topology.is_isolated() || endpoint.protocol == Protocol::Udp)
                && spec.hosts.iter().any(|h| h.host == endpoint.host)
                && endpoints.insert(endpoint),
            "NATIVE_ENDPOINT",
        )?;
    }
    require(spec.listeners.len() <= 8, "NATIVE_LISTENER_COUNT")?;
    let mut listeners = BTreeSet::new();
    for listener in &spec.listeners {
        require(
            topology.socket(listener.address)
                && (!topology.is_isolated() || listener.protocol == Protocol::Udp)
                && addresses.contains(&listener.address.ip())
                && listeners.insert((listener.protocol, listener.address))
                && (1..=4).contains(&listener.sources.len()),
            "NATIVE_LISTENER",
        )?;
        let mut sources = BTreeSet::new();
        for source in &listener.sources {
            require(
                source.valid()
                    && source.network.is_ipv4() == listener.address.is_ipv4()
                    && (!topology.is_isolated()
                        || (topology.ip(source.network)
                            && source.prefix == ip_bits(source.network).1))
                    && sources.insert(source),
                "NATIVE_SOURCE",
            )?;
        }
    }
    mapping::validate(spec, topology)?;
    require(
        (1..=64).contains(&spec.limits.max_connections)
            && (1..=16_777_216).contains(&spec.limits.max_bytes_per_second)
            && (1..=32).contains(&spec.limits.control_objects_per_second),
        "NATIVE_LIMITS",
    )
}
/// Every declared host binding must appear verbatim in the protected configuration: the same
/// label, identity key and group. A label never implies a group on its own, so the protected
/// configuration stays the only authority over which scopes exist.
fn protected_hosts(spec: &Spec, authority: &Spec) -> Result<()> {
    require(
        spec.hosts.iter().all(|host| authority.hosts.contains(host)),
        "NATIVE_HOST_BINDING",
    )
}
fn subset(spec: &Spec, authority: &Spec) -> Result<()> {
    require(
        spec.network_id == authority.network_id
            && spec.local_node_id == authority.local_node_id
            && spec.pins == authority.pins
            && spec.cleanup_id == authority.cleanup_id
            && spec.created_at >= authority.created_at
            && spec.expires_at <= authority.expires_at,
        "NATIVE_AUTHORITY_BINDING",
    )?;
    require(
        spec.interfaces.iter().all(|i| {
            authority.interfaces.iter().any(|a| {
                i.name == a.name
                    && i.index == a.index
                    && i.addresses.iter().all(|v| a.addresses.contains(v))
            })
        }) && spec
            .allowed_endpoints
            .iter()
            .all(|e| authority.allowed_endpoints.contains(e))
            && spec.listeners.iter().all(|l| {
                authority.listeners.iter().any(|a| {
                    l.protocol == a.protocol
                        && l.address == a.address
                        && l.sources
                            .iter()
                            .all(|s| a.sources.iter().any(|p| s.subset_of(p)))
                })
            })
            && (!spec.public_dht || authority.public_dht)
            && (!spec.discovery_peers || authority.discovery_peers)
            && mapping::subset(
                spec.gateway_mapping.as_ref(),
                authority.gateway_mapping.as_ref(),
            )
            && spec.limits.max_connections <= authority.limits.max_connections
            && spec.limits.max_bytes_per_second <= authority.limits.max_bytes_per_second
            && spec.limits.control_objects_per_second
                <= authority.limits.control_objects_per_second,
        "NATIVE_AUTHORITY_SUBSET",
    )
}

/// Shared native-test capability; it grants neither membership nor socket ownership.
#[derive(Clone)]
pub struct NativePermit {
    inner: Arc<Inner>,
}
struct Inner {
    spec: Spec,
    /// Effective isolated DHT targets: `R(spec)` once the build authorization enables the role,
    /// otherwise empty. Presence of this list *is* the isolated role.
    isolated_dht: Vec<SocketAddrV4>,
    /// Bounded original reservations survive a subject narrowing its endpoint subset.
    authority_endpoints: Vec<Endpoint>,
    topology: Topology,
    fixture: Option<Fixture>,
    deadline: Instant,
    state: Mutex<State>,
}
struct State {
    closed: bool,
    last_tick: Instant,
    connections: u16,
    bytes: u128,
    control: u128,
}
const UNIT: u128 = 1_000_000_000;
/// A shared connection reservation, released on drop and intentionally not Clone.
pub struct ConnectionLease {
    inner: Arc<Inner>,
}
impl Drop for ConnectionLease {
    fn drop(&mut self) {
        if let Ok(mut state) = self.inner.state.lock() {
            state.connections = state.connections.saturating_sub(1);
        }
    }
}
impl NativePermit {
    /// Compares shared lifecycle and budget identity without granting authority.
    pub fn shares_state(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }
    /// `authority` must be independently established by the protected app loader.
    pub fn authorize(spec: Spec, authority: &Spec) -> Result<Self> {
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Invalid("NATIVE_CLOCK"))?;
        Self::authorize_at(spec, authority, wall, Instant::now())
    }
    /// Test-only isolated-loopback admission; the production `authorize` path never reaches it.
    #[cfg(feature = "isolated-kernel-fixture")]
    /// Isolated fixture without the isolated DHT role; the common case.
    pub fn authorize_isolated_fixture(
        spec: Spec,
        authority: &Spec,
        fixture: Fixture,
    ) -> Result<Self> {
        Self::authorize_isolated_dht_fixture(spec, authority, fixture, Vec::new())
    }
    /// Isolated fixture whose build authorization enabled the isolated DHT role.
    pub fn authorize_isolated_dht_fixture(
        spec: Spec,
        authority: &Spec,
        fixture: Fixture,
        isolated_dht: Vec<SocketAddrV4>,
    ) -> Result<Self> {
        // The isolated topologies only exist with the fixture feature, and a build without it must
        // still compile: an isolated authorization is unsupported rather than a compile error.
        #[cfg(not(feature = "isolated-kernel-fixture"))]
        {
            let _ = (spec, authority, fixture, isolated_dht);
            Err(Error::Invalid("NATIVE_FIXTURE_UNSUPPORTED"))
        }
        #[cfg(feature = "isolated-kernel-fixture")]
        {
            let wall = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Error::Invalid("NATIVE_CLOCK"))?;
            let topology = Topology::isolated_for(&spec, !isolated_dht.is_empty());
            Self::mint(
                spec,
                authority,
                topology,
                Some(fixture),
                wall,
                Instant::now(),
                isolated_dht,
            )
        }
    }
    fn authorize_at(spec: Spec, authority: &Spec, wall: Duration, tick: Instant) -> Result<Self> {
        Self::mint(
            spec,
            authority,
            Topology::Normal,
            None,
            wall,
            tick,
            Vec::new(),
        )
    }
    fn mint(
        spec: Spec,
        authority: &Spec,
        topology: Topology,
        fixture: Option<Fixture>,
        wall: Duration,
        tick: Instant,
        isolated_dht: Vec<SocketAddrV4>,
    ) -> Result<Self> {
        require(
            topology.is_isolated() == fixture.is_some(),
            "NATIVE_FIXTURE_NAMESPACE",
        )?;
        // One place validates the recorded namespace pair, so no minting path can skip it.
        #[cfg(feature = "isolated-kernel-fixture")]
        if let Some(fixture) = fixture {
            require(fixture.valid(), "NATIVE_FIXTURE_NAMESPACE")?;
        }
        #[cfg(feature = "isolated-kernel-fixture")]
        let authority_topology = if topology.is_isolated() {
            require(
                topology == Topology::isolated_for(&spec, !isolated_dht.is_empty()),
                "NATIVE_FIXTURE_ROLE_DENIED",
            )?;
            Topology::isolated_for(authority, !isolated_dht.is_empty())
        } else {
            topology
        };
        #[cfg(not(feature = "isolated-kernel-fixture"))]
        let authority_topology = topology;
        validate(authority, authority_topology)?;
        validate(&spec, topology)?;
        protected_hosts(&spec, authority)?;
        subset(&spec, authority)?;
        // The isolated DHT role is a build-level capability with a strict three-level subset:
        // declared targets, authorization targets, and the build list.
        require(
            !(spec.public_dht && !isolated_dht.is_empty()),
            "NATIVE_ISOLATED_DHT_CONFLICT",
        )?;
        require(
            !(authority.public_dht && !isolated_dht.is_empty()),
            "NATIVE_ISOLATED_DHT_CONFLICT",
        )?;
        if !isolated_dht.is_empty() {
            let declared = isolated_remote_candidates(&spec, topology)?;
            let allowed = isolated_remote_candidates(authority, authority_topology)?;
            let build = isolated_dht.iter().copied().collect::<BTreeSet<_>>();
            require(
                build.len() == isolated_dht.len()
                    && build.iter().all(|address| topology.dht_target(*address))
                    && declared.iter().all(|address| allowed.contains(address))
                    && allowed.iter().all(|address| build.contains(address))
                    && declared.iter().all(|address| build.contains(address)),
                "NATIVE_ISOLATED_DHT_SUBSET",
            )?;
            require(!declared.is_empty(), "NATIVE_ISOLATED_DHT_SUBSET")?;
        }
        // Wall time is sampled exactly once, here, and converted into a monotonic deadline.
        // Every later observation uses `Instant`, so a wall-clock step cannot retire a live
        // permit (it can only be refused up front, before anything is minted).
        require(
            wall >= Duration::from_secs(spec.created_at)
                && wall < Duration::from_secs(spec.expires_at),
            "NATIVE_TIME",
        )?;
        let deadline = tick
            .checked_add(Duration::from_secs(spec.expires_at) - wall)
            .ok_or(Error::Invalid("NATIVE_CLOCK"))?;
        let state = State {
            closed: false,
            last_tick: tick,
            connections: 0,
            bytes: u128::from(spec.limits.max_bytes_per_second) * UNIT,
            control: u128::from(spec.limits.control_objects_per_second) * UNIT,
        };
        Ok(Self {
            inner: Arc::new(Inner {
                isolated_dht: if isolated_dht.is_empty() {
                    Vec::new()
                } else {
                    isolated_remote_candidates(&spec, topology)?
                },
                spec,
                authority_endpoints: authority.allowed_endpoints.clone(),
                topology,
                fixture,
                deadline,
                state: Mutex::new(state),
            }),
        })
    }
    fn state(&self) -> Result<MutexGuard<'_, State>> {
        let state = self
            .inner
            .state
            .lock()
            .map_err(|_| Error::Invalid("NATIVE_POISONED"))?;
        // The wall clock was already sampled once at mint; the lease and its refills are now
        // owned by the monotonic clock only.
        self.advance(state, Instant::now())
    }
    #[cfg(test)]
    fn state_at(&self, tick: Instant) -> Result<MutexGuard<'_, State>> {
        let state = self
            .inner
            .state
            .lock()
            .map_err(|_| Error::Invalid("NATIVE_POISONED"))?;
        self.advance(state, tick)
    }
    fn advance<'a>(
        &self,
        mut state: MutexGuard<'a, State>,
        tick: Instant,
    ) -> Result<MutexGuard<'a, State>> {
        if state.closed || tick < state.last_tick || tick >= self.inner.deadline {
            state.closed = true;
            return Err(Error::Invalid("NATIVE_CLOSED"));
        }
        let elapsed = tick.duration_since(state.last_tick).as_nanos();
        let limits = &self.inner.spec.limits;
        state.bytes = state
            .bytes
            .saturating_add(elapsed.saturating_mul(u128::from(limits.max_bytes_per_second)))
            .min(u128::from(limits.max_bytes_per_second) * UNIT);
        state.control = state
            .control
            .saturating_add(elapsed.saturating_mul(u128::from(limits.control_objects_per_second)))
            .min(u128::from(limits.control_objects_per_second) * UNIT);
        state.last_tick = tick;
        Ok(state)
    }
    pub fn check(&self) -> Result<()> {
        drop(self.state()?);
        Ok(())
    }
    pub fn close(&self) {
        if let Ok(mut state) = self.inner.state.lock() {
            state.closed = true;
        }
    }
    /// Declared DHT role metadata only; actual operations must recheck the lease.
    pub fn public_dht(&self) -> bool {
        self.inner.spec.public_dht
    }
    /// Declared dynamic peer role metadata only; this does not establish a peer identity.
    pub fn discovery_peers(&self) -> bool {
        self.inner.spec.discovery_peers
    }
    /// Check public DHT target metadata against the live lease, without spending I/O credit.
    /// Whether the build authorization enabled the isolated DHT role for this permit.
    pub fn isolated_dht_role(&self) -> bool {
        !self.inner.isolated_dht.is_empty()
    }
    /// Effective isolated DHT targets: `R(spec)`, not the wider build list.
    pub fn isolated_dht_targets(&self) -> &[SocketAddrV4] {
        &self.inner.isolated_dht
    }
    /// One isolated DHT target, including every node an iterative query returns.
    /// Dispatch by mode: the public rules stay untouched, and the isolated role never widens them.
    pub fn check_dht_endpoint(&self, remote: SocketAddrV4) -> Result<()> {
        if self.isolated_dht_role() {
            self.check_isolated_dht_endpoint(remote)
        } else {
            self.check_public_dht_endpoint(remote)
        }
    }
    pub fn check_isolated_dht_endpoint(&self, remote: SocketAddrV4) -> Result<()> {
        self.check()?;
        require(
            self.isolated_dht_role()
                && self.inner.topology.dht_target(remote)
                && self.inner.isolated_dht.contains(&remote),
            "NATIVE_ISOLATED_DHT_ENDPOINT_DENIED",
        )
    }
    pub fn check_public_dht_endpoint(&self, remote: SocketAddrV4) -> Result<()> {
        self.check()?;
        require(
            self.inner.spec.public_dht && self.inner.topology.dht_target(remote),
            "NATIVE_DHT_ENDPOINT_DENIED",
        )
    }
    /// Immutable declared metadata; observing it does not authorize an OS operation.
    pub fn interfaces(&self) -> &[Interface] {
        &self.inner.spec.interfaces
    }
    /// Recorded isolated-namespace identity; `None` for every production permit.
    pub fn fixture(&self) -> Option<Fixture> {
        self.inner.fixture
    }
    pub fn network_id(&self) -> NetworkId {
        self.inner.spec.network_id
    }
    pub fn local_node_id(&self) -> NodeId {
        self.inner.spec.local_node_id
    }
    pub fn cleanup_id(&self) -> [u8; 16] {
        self.inner.spec.cleanup_id
    }
    /// Immutable shared control ceiling; reading it does not spend or grant any I/O credit.
    pub fn control_objects_per_second(&self) -> u16 {
        self.inner.spec.limits.control_objects_per_second
    }
    pub fn remaining(&self) -> Result<Duration> {
        let state = self.state()?;
        Ok(self.inner.deadline - state.last_tick)
    }
    pub fn interface_index(&self, address: IpAddr) -> Result<u32> {
        self.check()?;
        self.inner
            .spec
            .interfaces
            .iter()
            .find(|i| i.addresses.contains(&address))
            .map(|i| i.index)
            .ok_or(Error::Invalid("NATIVE_INTERFACE_DENIED"))
    }
    /// Exact local-host source permission only; this grants no listener authority.
    pub fn check_outbound_source(&self, protocol: Protocol, local: SocketAddr) -> Result<u32> {
        self.check()?;
        require(
            self.inner.spec.allowed_endpoints.iter().any(|endpoint| {
                endpoint.protocol == protocol
                    && endpoint.address == local
                    && self.inner.spec.hosts.iter().any(|host| {
                        host.host == endpoint.host
                            && node_id(&host.public_key) == self.inner.spec.local_node_id
                    })
            }),
            "NATIVE_OUTBOUND_SOURCE_DENIED",
        )?;
        self.interface_index(local.ip())
    }
    /// Select one declared DHT source for an actual IPv4 Mesh socket; metadata only.
    pub fn dht_source_for_mesh(&self, mesh: SocketAddrV4) -> Result<SocketAddrV4> {
        self.check()?;
        require(
            self.inner.spec.public_dht || !self.inner.isolated_dht.is_empty(),
            "NATIVE_DHT_ROLE_DENIED",
        )?;
        require(mesh.port() != 0, "NATIVE_DHT_SOURCE_MISSING")?;
        let spec = &self.inner.spec;
        let mut candidates = spec.allowed_endpoints.iter().filter_map(|endpoint| {
            let SocketAddr::V4(address) = endpoint.address else {
                return None;
            };
            (endpoint.protocol == Protocol::Udp
                && address.ip() == mesh.ip()
                && address != mesh
                && spec.hosts.iter().any(|host| {
                    host.host == endpoint.host && node_id(&host.public_key) == spec.local_node_id
                })
                && spec.listeners.iter().any(|listener| {
                    listener.protocol == Protocol::Udp && listener.address == endpoint.address
                }))
            .then_some(address)
        });
        let source = candidates
            .next()
            .ok_or(Error::Invalid("NATIVE_DHT_SOURCE_MISSING"))?;
        require(candidates.next().is_none(), "NATIVE_DHT_SOURCE_AMBIGUOUS")?;
        self.check_outbound_source(Protocol::Udp, SocketAddr::V4(source))?;
        self.check_bind(Protocol::Udp, SocketAddr::V4(source))?;
        Ok(source)
    }
    pub fn check_bind(&self, protocol: Protocol, address: SocketAddr) -> Result<u32> {
        self.check()?;
        require(
            self.inner
                .spec
                .listeners
                .iter()
                .any(|l| l.protocol == protocol && l.address == address),
            "NATIVE_BIND_DENIED",
        )?;
        self.interface_index(address.ip())
    }
    /// Host identity allowlist only; this does not prove Noise possession or membership.
    pub fn check_identity(&self, peer: NodeId) -> Result<()> {
        self.check()?;
        require(
            self.inner
                .spec
                .hosts
                .iter()
                .any(|host| node_id(&host.public_key) == peer),
            "NATIVE_IDENTITY_DENIED",
        )
    }
    /// Destination allowlist only, for pre-auth replies/probes; not a peer identity proof.
    pub fn check_endpoint(&self, protocol: Protocol, remote: SocketAddr) -> Result<()> {
        self.check()?;
        require(
            self.inner
                .spec
                .allowed_endpoints
                .iter()
                .any(|endpoint| endpoint.protocol == protocol && endpoint.address == remote),
            "NATIVE_ENDPOINT_DENIED",
        )
    }
    pub fn check_peer(&self, protocol: Protocol, peer: NodeId, remote: SocketAddr) -> Result<()> {
        self.check()?;
        require(
            self.inner.spec.allowed_endpoints.iter().any(|e| {
                e.protocol == protocol
                    && e.address == remote
                    && self
                        .inner
                        .spec
                        .hosts
                        .iter()
                        .any(|h| h.host == e.host && node_id(&h.public_key) == peer)
            }),
            "NATIVE_PEER_DENIED",
        )
    }
    /// Discovery metadata precheck, not permission to send or accept on a listener.
    /// Source CIDRs, membership and Cookie/Noise/READY remain separate requirements.
    pub fn check_discovery_endpoint(&self, protocol: Protocol, remote: SocketAddr) -> Result<()> {
        self.check()?;
        require(
            self.inner.topology.discovery_static_target(remote),
            "NATIVE_ENDPOINT_DENIED",
        )?;
        if self.check_endpoint(protocol, remote).is_ok() {
            return Ok(());
        }
        self.check()?;
        require(
            self.dynamic_discovery_target(protocol, remote),
            "NATIVE_ENDPOINT_DENIED",
        )
    }
    /// Discovery metadata precheck for an already allowlisted identity; not membership or I/O.
    pub fn check_discovery_peer(
        &self,
        protocol: Protocol,
        peer: NodeId,
        remote: SocketAddr,
    ) -> Result<()> {
        self.check()?;
        require(
            self.inner.topology.discovery_static_target(remote),
            "NATIVE_PEER_DENIED",
        )?;
        if self.check_peer(protocol, peer, remote).is_ok() {
            return Ok(());
        }
        self.check()?;
        require(
            self.dynamic_discovery_target(protocol, remote)
                && self
                    .inner
                    .spec
                    .hosts
                    .iter()
                    .any(|host| node_id(&host.public_key) == peer),
            "NATIVE_PEER_DENIED",
        )
    }
    fn dynamic_discovery_target(&self, protocol: Protocol, remote: SocketAddr) -> bool {
        self.inner.spec.discovery_peers
            && protocol == Protocol::Udp
            && matches!(remote, SocketAddr::V4(address) if self.inner.topology.peer_target(address))
            && !self
                .inner
                .authority_endpoints
                .iter()
                .any(|endpoint| endpoint.protocol == protocol && endpoint.address == remote)
    }
    /// Source policy only; callers must still perform Cookie/Noise and peer authorization.
    pub fn check_accept(
        &self,
        protocol: Protocol,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<u32> {
        self.check()?;
        require(
            self.inner.topology.socket(remote)
                && self.inner.spec.listeners.iter().any(|l| {
                    l.protocol == protocol
                        && l.address == local
                        && l.sources.iter().any(|s| s.contains(remote.ip()))
                }),
            "NATIVE_ACCEPT_DENIED",
        )?;
        self.interface_index(local.ip())
    }
    /// Reserves one shared slot; consumers still own and must close their OS connection.
    pub fn acquire_connection(&self) -> Result<ConnectionLease> {
        self.reserve_connection(self.state()?)
    }
    #[cfg(test)]
    fn acquire_connection_at(&self, tick: Instant) -> Result<ConnectionLease> {
        self.reserve_connection(self.state_at(tick)?)
    }
    fn reserve_connection(&self, mut state: MutexGuard<'_, State>) -> Result<ConnectionLease> {
        require(
            state.connections < self.inner.spec.limits.max_connections,
            "NATIVE_CONNECTION_LIMIT",
        )?;
        state.connections += 1;
        Ok(ConnectionLease {
            inner: Arc::clone(&self.inner),
        })
    }
    pub fn charge_bytes(&self, amount: usize) -> Result<()> {
        let mut state = self.state()?;
        Self::deduct(&mut state, amount, false)
    }
    pub fn charge_control(&self, amount: usize) -> Result<()> {
        let mut state = self.state()?;
        Self::deduct(&mut state, amount, true)
    }
    /// Atomically charge bytes and one control unit for a datagram attempt.
    pub fn charge_datagram(&self, amount: usize) -> Result<()> {
        let mut state = self.state()?;
        Self::deduct_datagram(&mut state, amount)
    }
    #[cfg(test)]
    fn charge_datagram_at(&self, amount: usize, tick: Instant) -> Result<()> {
        let mut state = self.state_at(tick)?;
        Self::deduct_datagram(&mut state, amount)
    }
    fn deduct_datagram(state: &mut State, amount: usize) -> Result<()> {
        let cost = (amount as u128).saturating_mul(UNIT);
        require(
            cost <= state.bytes && UNIT <= state.control,
            "NATIVE_RATE_LIMIT",
        )?;
        state.bytes -= cost;
        state.control -= UNIT;
        Ok(())
    }
    #[cfg(test)]
    fn charge_at(&self, amount: usize, control: bool, tick: Instant) -> Result<()> {
        let mut state = self.state_at(tick)?;
        Self::deduct(&mut state, amount, control)
    }
    fn deduct(state: &mut State, amount: usize, control: bool) -> Result<()> {
        let balance = if control {
            &mut state.control
        } else {
            &mut state.bytes
        };
        let cost = (amount as u128).saturating_mul(UNIT);
        require(cost <= *balance, "NATIVE_RATE_LIMIT")?;
        *balance -= cost;
        Ok(())
    }
    /// Runs one send against the shared byte budget: reserve `amount`, call `write`, refund
    /// whatever the syscall proves it did not send. The refund is capped at the bucket
    /// capacity, so a late refund cannot mint allowance a caller has already been denied.
    ///
    /// `write` must perform at most one syscall on a nonblocking descriptor and must not call
    /// back into this permit: the shared state lock is held across reserve, syscall and refund,
    /// so any re-entry deadlocks. `Err` from the syscall means nothing was sent and refunds the
    /// whole reservation; `Ok(n)` with `n > amount` violates that contract and fails closed.
    pub fn with_write_budget(
        &self,
        amount: usize,
        write: impl FnOnce() -> std::io::Result<usize>,
    ) -> Result<std::io::Result<usize>> {
        self.reserve_write(self.state()?, amount, write)
    }
    #[cfg(test)]
    fn with_write_budget_at(
        &self,
        amount: usize,
        tick: Instant,
        write: impl FnOnce() -> std::io::Result<usize>,
    ) -> Result<std::io::Result<usize>> {
        self.reserve_write(self.state_at(tick)?, amount, write)
    }
    fn reserve_write(
        &self,
        mut state: MutexGuard<'_, State>,
        amount: usize,
        write: impl FnOnce() -> std::io::Result<usize>,
    ) -> Result<std::io::Result<usize>> {
        // Reserve the complete attempt before the syscall: a hard bound needs no later charge.
        Self::deduct(&mut state, amount, false)?;
        let result = write();
        let sent = match &result {
            Ok(sent) => {
                if *sent > amount {
                    state.closed = true;
                    return Err(Error::Invalid("NATIVE_WRITE_OVERFLOW"));
                }
                *sent
            }
            Err(_) => 0,
        };
        let capacity = u128::from(self.inner.spec.limits.max_bytes_per_second) * UNIT;
        state.bytes = state
            .bytes
            .saturating_add((amount - sent) as u128 * UNIT)
            .min(capacity);
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Labels are configuration data: tests use the same spellings their protected fixtures declare.
    const LOCAL: Host = Host::from_static("local");
    const GATEWAY: Host = Host::from_static("gateway");
    const WORK: Host = Host::from_static("work");
    const LAN_A: Host = Host::from_static("lan-a");
    const LAN_B: Host = Host::from_static("lan-b");
    const LOCAL_GROUP: Group = Group::from_static("local");
    const HOME: Group = Group::from_static("home");
    const WORK_GROUP: Group = Group::from_static("work");
    const REMOTE_LAN: Group = Group::from_static("remote-lan");
    fn fixture() -> Spec {
        Spec {
            network_id: [1; 32],
            local_node_id: node_id(&[2; 32]),
            pins: Pins {
                source: [3; 32],
                review: [4; 32],
                authorization: [5; 32],
            },
            created_at: 1000,
            expires_at: 1100,
            hosts: vec![
                HostBinding {
                    host: LOCAL,
                    public_key: [2; 32],
                    group: LOCAL_GROUP,
                },
                HostBinding {
                    host: LAN_A,
                    public_key: [6; 32],
                    group: REMOTE_LAN,
                },
                HostBinding {
                    host: LAN_B,
                    public_key: [7; 32],
                    group: REMOTE_LAN,
                },
            ],
            interfaces: vec![Interface {
                name: "eth0".into(),
                index: 2,
                addresses: vec!["100.64.1.2".parse().unwrap()],
            }],
            allowed_endpoints: vec![Endpoint {
                host: LAN_A,
                protocol: Protocol::Udp,
                address: "100.64.1.3:4000".parse().unwrap(),
            }],
            listeners: vec![Listener {
                protocol: Protocol::Udp,
                address: "100.64.1.2:4000".parse().unwrap(),
                sources: vec![Source {
                    network: "100.64.0.0".parse().unwrap(),
                    prefix: 10,
                }],
            }],
            limits: Limits {
                max_connections: 1,
                max_bytes_per_second: 10,
                control_objects_per_second: 2,
            },
            cleanup_id: [8; 16],
            public_dht: false,
            discovery_peers: false,
            gateway_mapping: None,
        }
    }
    fn mint(s: Spec, a: &Spec) -> Result<NativePermit> {
        NativePermit::authorize_at(s, a, Duration::from_secs(1000), Instant::now())
    }
    #[test]
    fn host_bindings_match_the_protected_config_exactly() {
        let mut config = fixture();
        config.hosts[0].host = GATEWAY;
        config.hosts[0].group = HOME;
        assert!(mint(config.clone(), &config).is_ok());
        // A label no longer implies a group: only the protected configuration decides. The same
        // label therefore mints under a different group when the config says so.
        for group in [LOCAL_GROUP, WORK_GROUP, REMOTE_LAN] {
            let mut reassigned = config.clone();
            reassigned.hosts[0].group = group;
            assert!(mint(reassigned.clone(), &reassigned).is_ok());
            // ... but a subject may not invent a group the protected config never declared.
            assert!(matches!(
                mint(reassigned, &config),
                Err(Error::Invalid("NATIVE_HOST_BINDING"))
            ));
        }
        // The identity key and the label are matched exactly in both directions.
        let mut key = config.clone();
        key.hosts[1].public_key = [9; 32];
        assert!(matches!(
            mint(key, &config),
            Err(Error::Invalid("NATIVE_HOST_BINDING"))
        ));
        let mut label = config.clone();
        label.hosts[0].host = WORK;
        assert!(matches!(
            mint(label, &config),
            Err(Error::Invalid("NATIVE_HOST_BINDING"))
        ));
        // Endpoints may only name a host the protected configuration declared.
        let mut endpoint = config.clone();
        endpoint.allowed_endpoints[0].host = WORK;
        assert!(matches!(
            mint(endpoint.clone(), &endpoint),
            Err(Error::Invalid("NATIVE_ENDPOINT"))
        ));
    }
    #[test]
    fn host_and_group_labels_are_bounded_and_validated() {
        assert_eq!(LOCAL.as_str(), "local");
        assert_eq!(LOCAL_GROUP.as_str(), "local");
        assert_eq!(Host::new("lan-peer").unwrap().as_str(), "lan-peer");
        assert_eq!(Group::new("remote_lan").unwrap().as_str(), "remote_lan");
        for bad in [
            "",
            " ",
            "host name",
            "host/name",
            "h\u{00e9}st",
            "caf\u{00e9}",
        ] {
            assert!(Host::new(bad).is_err(), "{bad:?}");
            assert!(Group::new(bad).is_err(), "{bad:?}");
        }
        let longest = "a".repeat(LABEL_MAX);
        assert!(Host::new(&longest).is_ok());
        let too_long = "a".repeat(LABEL_MAX + 1);
        assert!(Host::new(&too_long).is_err());
        // The label is data, so distinct spellings stay distinct and ordered.
        assert_ne!(LOCAL, WORK);
        assert_eq!(format!("{LOCAL:?}"), "Host(\"local\")");
        assert_eq!(format!("{LOCAL_GROUP}"), "local");
    }
    #[test]
    fn malformed_structures_and_authorities_fail() {
        let changes: &[fn(&mut Spec)] = &[
            |s| s.network_id = [0; 32],
            |s| s.local_node_id = [0; 32],
            |s| s.pins.source = [0; 32],
            |s| s.pins.review = [0; 32],
            |s| s.pins.authorization = [0; 32],
            |s| s.cleanup_id = [0; 16],
            |s| s.hosts[0].public_key = [0; 32],
            |s| s.hosts[1].public_key = s.hosts[0].public_key,
            |s| s.hosts.push(s.hosts[0].clone()),
            |s| s.local_node_id = [9; 32],
            |s| s.interfaces.clear(),
            |s| s.interfaces[0].index = 0,
            |s| s.interfaces[0].name = "é".into(),
            |s| s.interfaces[0].name = ".".into(),
            |s| s.interfaces[0].name = "..".into(),
            |s| s.interfaces[0].name = "eth/0".into(),
            |s| {
                let ip = s.interfaces[0].addresses[0];
                s.interfaces[0].addresses.push(ip);
            },
            |s| {
                let mut i = s.interfaces[0].clone();
                i.name = "eth1".into();
                i.index = 3;
                s.interfaces.push(i);
            },
            |s| s.interfaces[0].addresses[0] = "127.0.0.1".parse().unwrap(),
            |s| s.allowed_endpoints.push(s.allowed_endpoints[0].clone()),
            |s| s.allowed_endpoints[0].host = WORK,
            |s| s.allowed_endpoints[0].address.set_port(0),
            |s| s.listeners.push(s.listeners[0].clone()),
            |s| {
                let v = s.listeners[0].sources[0].clone();
                s.listeners[0].sources.push(v);
            },
            |s| s.listeners[0].sources[0].network = "100.64.1.1".parse().unwrap(),
            |s| s.listeners[0].sources[0].prefix = 33,
            |s| {
                s.listeners[0].sources[0] = Source {
                    network: "2001:db8::".parse().unwrap(),
                    prefix: 32,
                }
            },
            |s| s.limits.max_connections = 0,
            |s| s.limits.max_connections = 65,
            |s| s.limits.max_bytes_per_second = 0,
            |s| s.limits.max_bytes_per_second = 16_777_217,
            |s| s.limits.control_objects_per_second = 0,
            |s| s.limits.control_objects_per_second = 33,
            |s| s.expires_at = s.created_at,
            |s| s.expires_at = s.created_at + 901,
        ];
        for (i, change) in changes.iter().enumerate() {
            let mut s = fixture();
            change(&mut s);
            assert!(mint(s.clone(), &s).is_err(), "mutation {i}");
            assert!(mint(fixture(), &s).is_err(), "authority {i}");
        }
        for ip in [
            "0.0.0.0",
            "127.0.0.1",
            "169.254.1.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fe80::1",
            "ff02::1",
            "::ffff:100.64.1.3",
        ] {
            assert!(!usable_ip(ip.parse().unwrap()), "{ip}");
        }
        for (flow, scope) in [(1, 0), (0, 2)] {
            let a = std::net::SocketAddrV6::new("2001:db8::1".parse().unwrap(), 4000, flow, scope);
            assert!(!usable_socket(SocketAddr::V6(a)));
        }
        // Port 0 stays refused; the historical personal port is no longer a generic ban.
        assert!(!usable_socket("100.64.1.3:0".parse().unwrap()));
        assert!(usable_socket("100.64.1.3:47818".parse().unwrap()));
    }
    #[test]
    fn shared_identity_is_not_equal_authorization() {
        let spec = fixture();
        let first = mint(spec.clone(), &spec).unwrap();
        let independent = mint(spec.clone(), &spec).unwrap();
        assert!(first.shares_state(&first.clone()));
        assert!(!first.shares_state(&independent));
        first.close();
        assert!(first.shares_state(&first.clone()));
        assert!(!first.shares_state(&independent));
    }

    #[test]
    fn authority_identity_and_resource_subsets() {
        let a = fixture();
        let changes: &[fn(&mut Spec)] = &[
            |s| s.network_id = [9; 32],
            |s| s.cleanup_id = [9; 16],
            |s| s.pins.source = [9; 32],
            |s| s.pins.review = [9; 32],
            |s| s.pins.authorization = [9; 32],
            |s| s.hosts[1].public_key = [9; 32],
            |s| {
                s.hosts[0].public_key = [9; 32];
                s.local_node_id = node_id(&[9; 32]);
            },
            |s| s.interfaces[0].name = "eth1".into(),
            |s| s.interfaces[0].index = 3,
            |s| {
                s.interfaces[0]
                    .addresses
                    .push("100.64.1.5".parse().unwrap())
            },
            |s| s.allowed_endpoints[0].protocol = Protocol::Tcp,
            |s| s.allowed_endpoints[0].address.set_port(4001),
            |s| s.allowed_endpoints[0].host = LAN_B,
            |s| s.listeners[0].protocol = Protocol::Tcp,
            |s| s.listeners[0].address.set_port(4001),
            |s| {
                s.listeners[0].sources[0].network = "100.0.0.0".parse().unwrap();
                s.listeners[0].sources[0].prefix = 8;
            },
            |s| {
                s.listeners[0].sources[0] = Source {
                    network: "2001:db8::".parse().unwrap(),
                    prefix: 32,
                }
            },
            |s| s.limits.max_connections = 2,
            |s| s.limits.max_bytes_per_second = 11,
            |s| s.limits.control_objects_per_second = 3,
            |s| s.created_at = 999,
            |s| s.expires_at = 1101,
        ];
        for (i, change) in changes.iter().enumerate() {
            let mut s = a.clone();
            change(&mut s);
            assert!(mint(s, &a).is_err(), "subset {i}");
        }
        let mut s = a.clone();
        s.hosts.pop();
        s.expires_at = 1050;
        s.limits.max_bytes_per_second = 5;
        s.listeners[0].sources[0] = Source {
            network: "100.64.1.0".parse().unwrap(),
            prefix: 24,
        };
        assert!(mint(s, &a).is_ok());
        let mut any = a.clone();
        any.listeners[0].sources[0] = Source {
            network: "0.0.0.0".parse().unwrap(),
            prefix: 0,
        };
        assert!(mint(a.clone(), &any).is_ok());
        assert!(mint(any, &a).is_err());
    }
    #[test]
    fn dht_target_refusal_preserves_lease_and_rate_budget_refills() {
        let mut spec = fixture();
        let wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        spec.created_at = wall.as_secs();
        spec.expires_at = spec.created_at + 100;
        spec.public_dht = true;
        let tick = Instant::now();
        let permit = NativePermit::authorize_at(spec.clone(), &spec, wall, tick).unwrap();
        // Port 0 stays refused, while the historical personal port is now an ordinary service
        // port and is accepted like any other.
        assert!(
            permit
                .check_public_dht_endpoint("8.8.8.8:0".parse().unwrap())
                .is_err()
        );
        assert!(
            permit
                .check_public_dht_endpoint("8.8.8.8:47818".parse().unwrap())
                .is_ok()
        );
        assert!(
            permit
                .check_public_dht_endpoint("8.8.8.8:6881".parse().unwrap())
                .is_ok()
        );
        let tick = Instant::now();
        let budget = NativePermit::authorize_at(spec.clone(), &spec, wall, tick).unwrap();
        budget.charge_at(10, false, tick).unwrap();
        assert!(budget.charge_at(1, false, tick).is_err());
        budget
            .charge_at(1, false, tick + Duration::from_millis(100))
            .unwrap();
    }

    #[test]
    fn dht_source_selector_requires_one_local_owned_registered_listener() {
        let mut spec = fixture();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        spec.created_at = now;
        spec.expires_at = now + 100;
        spec.public_dht = true;
        let mesh: SocketAddrV4 = "100.64.1.2:4000".parse().unwrap();
        let source: SocketAddrV4 = "100.64.1.2:4001".parse().unwrap();
        let permit = |s: &Spec| NativePermit::authorize(s.clone(), s).unwrap();
        assert!(permit(&spec).dht_source_for_mesh(mesh).is_err());
        spec.allowed_endpoints.push(Endpoint {
            host: LOCAL,
            protocol: Protocol::Udp,
            address: SocketAddr::V4(source),
        });
        assert!(permit(&spec).dht_source_for_mesh(mesh).is_err());
        let mut listener = spec.listeners[0].clone();
        listener.address = SocketAddr::V4(source);
        spec.listeners.push(listener.clone());
        assert_eq!(permit(&spec).dht_source_for_mesh(mesh).unwrap(), source);
        assert!(permit(&spec).dht_source_for_mesh(source).is_err());
        assert!(
            permit(&spec)
                .dht_source_for_mesh("100.64.1.4:4000".parse().unwrap())
                .is_err()
        );
        assert!(
            permit(&spec)
                .dht_source_for_mesh("100.64.1.2:0".parse().unwrap())
                .is_err()
        );
        let mut remote = spec.clone();
        remote.allowed_endpoints.last_mut().unwrap().host = LAN_A;
        assert!(permit(&remote).dht_source_for_mesh(mesh).is_err());
        let mut relabeled = spec.clone();
        relabeled.hosts[0].public_key = [6; 32];
        relabeled.hosts[1].public_key = [2; 32];
        relabeled.allowed_endpoints.last_mut().unwrap().host = LAN_A;
        assert_eq!(
            permit(&relabeled).dht_source_for_mesh(mesh).unwrap(),
            source
        );
        let mut no_role = spec.clone();
        no_role.public_dht = false;
        assert!(permit(&no_role).dht_source_for_mesh(mesh).is_err());
        let mut ambiguous = spec.clone();
        let mut second = ambiguous.allowed_endpoints.last().unwrap().clone();
        second.address.set_port(4002);
        ambiguous.allowed_endpoints.push(second);
        listener.address.set_port(4002);
        ambiguous.listeners.push(listener);
        assert!(matches!(
            permit(&ambiguous).dht_source_for_mesh(mesh),
            Err(Error::Invalid("NATIVE_DHT_SOURCE_AMBIGUOUS"))
        ));
        let closed = permit(&spec);
        closed.close();
        assert!(closed.dht_source_for_mesh(mesh).is_err());
    }

    #[test]
    fn outbound_only_permit_has_no_listener_authority() {
        let mut spec = fixture();
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        spec.created_at = wall;
        spec.expires_at = wall + 100;
        let original = spec.clone();
        spec.listeners.clear();
        let permit = NativePermit::authorize(spec.clone(), &spec).unwrap();
        assert!(
            permit
                .check_bind(Protocol::Udp, original.listeners[0].address)
                .is_err()
        );
        assert!(
            permit
                .check_accept(
                    Protocol::Udp,
                    original.listeners[0].address,
                    original.allowed_endpoints[0].address
                )
                .is_err()
        );
        assert!(
            permit
                .check_peer(
                    Protocol::Udp,
                    node_id(&[6; 32]),
                    original.allowed_endpoints[0].address
                )
                .is_ok()
        );
        assert!(NativePermit::authorize(original, &spec).is_err());
    }

    #[test]
    fn outbound_source_is_exact_local_identity_and_not_listener_authority() {
        let mut spec = fixture();
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        spec.created_at = wall;
        spec.expires_at = wall + 100;
        let local = spec.listeners[0].address;
        let remote = spec.allowed_endpoints[0].address;
        spec.listeners.clear();
        spec.allowed_endpoints.push(Endpoint {
            host: LOCAL,
            protocol: Protocol::Tcp,
            address: local,
        });
        let permit = NativePermit::authorize(spec.clone(), &spec).unwrap();
        assert_eq!(
            permit.check_outbound_source(Protocol::Tcp, local).unwrap(),
            2
        );
        assert!(permit.check_bind(Protocol::Tcp, local).is_err());
        assert!(permit.check_accept(Protocol::Tcp, local, remote).is_err());
        assert!(permit.check_outbound_source(Protocol::Udp, local).is_err());
        for address in [
            "100.64.1.2:4001",
            "100.64.1.4:4000",
            "0.0.0.0:4000",
            "100.64.1.2:0",
        ] {
            assert!(
                permit
                    .check_outbound_source(Protocol::Tcp, address.parse().unwrap())
                    .is_err(),
                "{address}"
            );
        }
        let changes: &[fn(&mut Spec)] = &[
            |s| s.allowed_endpoints[1].host = LAN_A,
            |s| s.allowed_endpoints[1].protocol = Protocol::Udp,
            |s| s.allowed_endpoints[1].address.set_port(4001),
            |s| {
                s.allowed_endpoints[1]
                    .address
                    .set_ip("100.64.1.4".parse().unwrap())
            },
            |s| s.interfaces[0].addresses[0] = "100.64.1.4".parse().unwrap(),
            |s| {
                s.allowed_endpoints.pop();
            },
        ];
        for (i, change) in changes.iter().enumerate() {
            let mut denied = spec.clone();
            change(&mut denied);
            let permit = NativePermit::authorize(denied.clone(), &denied).unwrap();
            assert!(
                permit.check_outbound_source(Protocol::Tcp, local).is_err(),
                "mutation {i}"
            );
        }
        // The local host tag comes from the crypto identity, not the LOCAL spelling.
        spec.local_node_id = node_id(&[6; 32]);
        spec.allowed_endpoints[1].host = LAN_A;
        let permit = NativePermit::authorize(spec.clone(), &spec).unwrap();
        assert_eq!(
            permit.check_outbound_source(Protocol::Tcp, local).unwrap(),
            2
        );

        // A listener alone must not implicitly authorize an outbound source.
        spec.listeners = fixture().listeners;
        spec.allowed_endpoints.pop();
        let permit = NativePermit::authorize(spec.clone(), &spec).unwrap();
        assert!(permit.check_outbound_source(Protocol::Udp, local).is_err());
    }

    #[test]
    fn expiry_and_close_are_permanent() {
        let s = fixture();
        let t = Instant::now();
        let w = Duration::from_secs(1000);
        for wall in [999, 1100, 1101] {
            assert!(
                NativePermit::authorize_at(s.clone(), &s, Duration::from_secs(wall), t).is_err()
            );
        }
        // The mint wall becomes one monotonic deadline. Expiry is sticky and shared by every
        // clone, and a backward `Instant` is misuse rather than a recoverable clock step.
        for elapsed in [100, 101] {
            let p = NativePermit::authorize_at(s.clone(), &s, w, t).unwrap();
            let c = p.clone();
            assert!(p.state_at(t + Duration::from_secs(elapsed)).is_err());
            assert!(c.state_at(t).is_err());
        }
        let p = NativePermit::authorize_at(s.clone(), &s, w, t).unwrap();
        drop(p.state_at(t + Duration::from_secs(1)).unwrap());
        assert!(p.state_at(t).is_err());
        let p = mint(s.clone(), &s).unwrap();
        let c = p.clone();
        p.close();
        assert!(c.check().is_err());
    }
    #[test]
    fn mint_samples_wall_once_and_the_monotonic_clock_owns_the_lease() {
        let s = fixture();
        let t = Instant::now();
        let w = Duration::from_secs(1000);
        // The injected mint wall is far in the past relative to the real wall clock. A permit
        // that re-read `SystemTime` on every check (and retired the lease on a backward step)
        // would already treat this one as expired; the lifetime is owned by `Instant` alone.
        let p = NativePermit::authorize_at(s.clone(), &s, w, t).unwrap();
        p.check().unwrap();
        let remaining = p.remaining().unwrap();
        assert!(remaining <= Duration::from_secs(100));
        assert!(remaining > Duration::from_secs(90));
        assert!(p.state_at(t + Duration::from_secs(100)).is_err());
        assert!(p.state_at(t).is_err());
    }
    #[test]
    fn datagram_budget_is_atomic_shared_and_charged_per_attempt() {
        let spec = fixture();
        let tick = Instant::now();
        let wall = Duration::from_secs(1000);
        let new = || NativePermit::authorize_at(spec.clone(), &spec, wall, tick).unwrap();

        let permit = new();
        let clone = permit.clone();
        assert!(permit.charge_datagram_at(11, tick).is_err());
        clone.charge_at(2, true, tick).unwrap();
        clone.charge_at(10, false, tick).unwrap();

        let permit = new();
        let clone = permit.clone();
        permit.charge_at(2, true, tick).unwrap();
        assert!(permit.charge_datagram_at(5, tick).is_err());
        clone.charge_at(10, false, tick).unwrap();

        let permit = new();
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let permit = permit.clone();
                std::thread::spawn(move || permit.charge_datagram_at(3, tick).is_ok())
            })
            .collect();
        let successes = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .filter(|success| *success)
            .count();
        assert_eq!(successes, 2);
        permit.charge_at(4, false, tick).unwrap();
        assert!(permit.charge_at(1, true, tick).is_err());
        permit.close();
        assert!(permit.charge_datagram_at(0, tick).is_err());

        let permit = new();
        permit.charge_datagram_at(4, tick).unwrap();
        // A charged attempt has no refund callback, regardless of the later syscall result.
        permit.charge_at(6, false, tick).unwrap();
        permit.charge_at(1, true, tick).unwrap();
        assert!(permit.charge_datagram_at(0, tick).is_err());
    }

    #[test]
    fn clone_budgets_and_drop_leases() {
        let s = fixture();
        let t = Instant::now();
        let w = Duration::from_secs(1000);
        let p = NativePermit::authorize_at(s.clone(), &s, w, t).unwrap();
        let c = p.clone();
        p.charge_at(10, false, t).unwrap();
        assert!(c.charge_at(1, false, t).is_err());
        p.charge_at(2, true, t).unwrap();
        assert!(c.charge_at(1, true, t).is_err());
        let later = t + Duration::from_millis(500);
        assert!(p.charge_at(6, false, later).is_err());
        c.charge_at(5, false, later).unwrap();
        c.charge_at(1, true, later).unwrap();
        assert!(p.charge_at(1, true, later).is_err());
        let lease = p.acquire_connection_at(later).unwrap();
        assert!(c.acquire_connection_at(later).is_err());
        drop(lease);
        let _lease = c.acquire_connection_at(later).unwrap();
        let later = t + Duration::from_secs(10);
        assert!(p.charge_at(11, false, later).is_err());
        p.charge_at(10, false, later).unwrap();
    }
    #[test]
    fn write_budget_charges_only_bytes_the_syscall_sent() {
        let s = fixture();
        let t = Instant::now();
        let w = Duration::from_secs(1000);
        let p = NativePermit::authorize_at(s.clone(), &s, w, t).unwrap();
        // Only the partial tail that the syscall reported is charged.
        assert_eq!(p.with_write_budget_at(4, t, || Ok(1)).unwrap().unwrap(), 1);
        p.charge_at(9, false, t).unwrap();
        assert!(p.charge_at(1, false, t).is_err());

        // Repeated backpressure never spends budget; the send result is preserved.
        let p = NativePermit::authorize_at(s.clone(), &s, w, t).unwrap();
        for _ in 0..64 {
            let error = p
                .with_write_budget_at(10, t, || {
                    Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
                })
                .unwrap()
                .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
            let error = p
                .with_write_budget_at(10, t, || {
                    Err(std::io::Error::from(std::io::ErrorKind::Interrupted))
                })
                .unwrap()
                .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::Interrupted);
        }
        p.charge_at(10, false, t).unwrap();

        // Hard syscall errors refund too; they stay syscall errors, not budget errors.
        let p = NativePermit::authorize_at(s.clone(), &s, w, t).unwrap();
        let error = p
            .with_write_budget_at(10, t, || {
                Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
            })
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        p.charge_at(10, false, t).unwrap();
    }
    #[test]
    fn write_budget_refund_is_capped_and_never_runs_denied_or_closed_sends() {
        let s = fixture();
        let t = Instant::now();
        let w = Duration::from_secs(1000);
        let p = NativePermit::authorize_at(s.clone(), &s, w, t).unwrap();
        // A refund restores exactly the unsent part and never more than the reservation.
        p.charge_at(5, false, t).unwrap();
        assert_eq!(p.with_write_budget_at(5, t, || Ok(0)).unwrap().unwrap(), 0);
        // All 5 bytes came back; the previous code kept the whole unsent attempt charged.
        p.charge_at(5, false, t).unwrap();
        assert!(p.charge_at(1, false, t).is_err());

        // The refund is capped at capacity, so a full bucket can never be over-issued.
        let p = NativePermit::authorize_at(s.clone(), &s, w, t).unwrap();
        let later = t + Duration::from_secs(1);
        p.with_write_budget_at(10, later, || Ok(0))
            .unwrap()
            .unwrap();
        p.charge_at(10, false, later).unwrap();
        assert!(p.charge_at(1, false, later).is_err());

        // No budget means no syscall at all.
        let p = NativePermit::authorize_at(s.clone(), &s, w, t).unwrap();
        p.charge_at(10, false, t).unwrap();
        let ran = std::cell::Cell::new(false);
        let error = p
            .with_write_budget_at(1, t, || {
                ran.set(true);
                Ok(1)
            })
            .err()
            .unwrap();
        assert!(matches!(error, Error::Invalid("NATIVE_RATE_LIMIT")));
        assert!(!ran.get());

        // Expiry and explicit close reject before the syscall.
        let p = NativePermit::authorize_at(s.clone(), &s, w, t).unwrap();
        assert!(
            p.with_write_budget_at(1, t + Duration::from_secs(100), || {
                ran.set(true);
                Ok(1)
            })
            .is_err()
        );
        assert!(!ran.get() && p.check().is_err());
        let p = NativePermit::authorize_at(s.clone(), &s, w, t).unwrap();
        p.close();
        assert!(
            p.with_write_budget_at(1, t, || {
                ran.set(true);
                Ok(1)
            })
            .is_err()
        );
        assert!(!ran.get());

        // Shared users stay on one account: a refund does not hand a clone a fresh budget.
        let p = NativePermit::authorize_at(s.clone(), &s, w, t).unwrap();
        let c = p.clone();
        p.charge_at(9, false, t).unwrap();
        assert!(c.with_write_budget_at(2, t, || Ok(2)).is_err());
        // A refund of another clone's unsent byte goes back to the same shared balance.
        assert_eq!(c.with_write_budget_at(1, t, || Ok(0)).unwrap().unwrap(), 0);
        p.charge_at(1, false, t).unwrap();
        assert!(c.charge_at(1, false, t).is_err());

        // An over-reported send fails closed without crediting the phantom bytes back.
        let p = NativePermit::authorize_at(s.clone(), &s, w, t).unwrap();
        assert!(matches!(
            p.with_write_budget_at(2, t, || Ok(3)).err(),
            Some(Error::Invalid("NATIVE_WRITE_OVERFLOW"))
        ));
        assert!(p.charge_at(1, false, t).is_err());
        assert!(p.check().is_err());
    }
    #[test]
    fn write_reservation_stays_locked_until_the_syscall_completes() {
        let s = fixture();
        let t = Instant::now();
        let w = Duration::from_secs(1000);
        let p = NativePermit::authorize_at(s.clone(), &s, w, t).unwrap();
        p.with_write_budget_at(10, t, || {
            assert!(matches!(
                p.inner.state.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            ));
            Ok(0)
        })
        .unwrap()
        .unwrap();
        p.charge_at(10, false, t).unwrap();
        assert!(p.charge_at(1, false, t).is_err());
    }
    #[test]
    fn public_roles_are_independent_bounded_and_revocable() {
        let mut base = fixture();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        base.created_at = now;
        base.expires_at = now + 100;
        let public: SocketAddr = "8.8.8.8:6881".parse().unwrap();
        let assigned: SocketAddr = "1.1.1.1:6881".parse().unwrap();
        base.allowed_endpoints.push(Endpoint {
            host: LAN_A,
            protocol: Protocol::Udp,
            address: assigned,
        });
        let peer = node_id(&[6; 32]);
        let static_remote = base.allowed_endpoints[0].address;
        let local = base.listeners[0].address;
        let off = NativePermit::authorize(base.clone(), &base).unwrap();
        assert!(off.check_peer(Protocol::Udp, peer, static_remote).is_ok());
        assert!(off.check_peer(Protocol::Udp, peer, public).is_err());
        assert!(off.check_endpoint(Protocol::Udp, public).is_err());
        assert!(
            off.check_public_dht_endpoint("8.8.8.8:6881".parse().unwrap())
                .is_err()
        );
        for (dht, peers) in [(true, false), (false, true), (true, true)] {
            let mut granted = base.clone();
            granted.public_dht = dht;
            granted.discovery_peers = peers;
            assert!(NativePermit::authorize(granted.clone(), &base).is_err());
            assert!(NativePermit::authorize(base.clone(), &granted).is_ok());
            let permit = NativePermit::authorize(granted.clone(), &granted).unwrap();
            assert_eq!(
                (permit.public_dht(), permit.discovery_peers()),
                (dht, peers)
            );
            assert_eq!(
                permit
                    .check_public_dht_endpoint("8.8.8.8:6881".parse().unwrap())
                    .is_ok(),
                dht
            );
            assert!(matches!(
                permit.check_endpoint(Protocol::Udp, public),
                Err(Error::Invalid("NATIVE_ENDPOINT_DENIED"))
            ));
            assert!(matches!(
                permit.check_peer(Protocol::Udp, peer, public),
                Err(Error::Invalid("NATIVE_PEER_DENIED"))
            ));
            assert_eq!(
                permit
                    .check_discovery_endpoint(Protocol::Udp, public)
                    .is_ok(),
                peers
            );
            assert_eq!(
                permit
                    .check_discovery_peer(Protocol::Udp, peer, public)
                    .is_ok(),
                peers
            );
            assert!(
                permit
                    .check_discovery_peer(Protocol::Udp, [99; 32], public)
                    .is_err()
            );
            assert!(
                permit
                    .check_discovery_peer(Protocol::Udp, peer, assigned)
                    .is_ok()
            );
            assert!(
                permit
                    .check_discovery_peer(Protocol::Udp, node_id(&[7; 32]), assigned)
                    .is_err()
            );
            assert!(
                permit
                    .check_discovery_peer(Protocol::Tcp, peer, public)
                    .is_err()
            );
            assert!(permit.check_accept(Protocol::Udp, local, public).is_err());
            assert!(
                permit
                    .check_peer(Protocol::Udp, peer, static_remote)
                    .is_ok()
            );
            for text in [
                "10.1.2.3:6881",
                "127.0.0.1:6881",
                "192.0.2.1:6881",
                "8.8.8.8:0",
                "[2001:4860:4860::8888]:6881",
            ] {
                let address: SocketAddr = text.parse().unwrap();
                assert!(permit.check_endpoint(Protocol::Udp, address).is_err());
                assert!(permit.check_peer(Protocol::Udp, peer, address).is_err());
                assert!(
                    permit
                        .check_discovery_endpoint(Protocol::Udp, address)
                        .is_err()
                );
                assert!(
                    permit
                        .check_discovery_peer(Protocol::Udp, peer, address)
                        .is_err()
                );
                if let SocketAddr::V4(address) = address {
                    assert!(permit.check_public_dht_endpoint(address).is_err());
                }
            }
            // Metadata checks never spend or reset the shared credits.
            let clone = permit.clone();
            let tick = permit.state().unwrap().last_tick;
            permit.charge_at(10, false, tick).unwrap();
            permit.charge_at(2, true, tick).unwrap();
            assert!(clone.charge_at(1, false, tick).is_err());
            assert!(clone.charge_at(1, true, tick).is_err());
            permit.close();
            assert!(clone.check_peer(Protocol::Udp, peer, public).is_err());
            assert!(clone.check_endpoint(Protocol::Udp, public).is_err());
            assert!(
                clone
                    .check_discovery_endpoint(Protocol::Udp, public)
                    .is_err()
            );
            assert!(
                clone
                    .check_discovery_peer(Protocol::Udp, peer, public)
                    .is_err()
            );
            assert!(
                clone
                    .check_public_dht_endpoint("8.8.8.8:6881".parse().unwrap())
                    .is_err()
            );
        }
        let mut both = base.clone();
        both.public_dht = true;
        both.discovery_peers = true;
        let tick = Instant::now();
        let expired =
            NativePermit::authorize_at(both.clone(), &both, Duration::from_secs(now), tick)
                .unwrap();
        assert!(expired.state_at(tick + Duration::from_secs(100)).is_err());
        assert!(
            expired
                .check_public_dht_endpoint("8.8.8.8:6881".parse().unwrap())
                .is_err()
        );
        assert!(expired.check_peer(Protocol::Udp, peer, public).is_err());
        assert!(
            expired
                .check_discovery_peer(Protocol::Udp, peer, public)
                .is_err()
        );
        assert!(
            expired
                .check_discovery_endpoint(Protocol::Udp, public)
                .is_err()
        );
    }

    #[test]
    fn authority_reservations_survive_child_endpoint_removal() {
        let mut authority = fixture();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        authority.created_at = now;
        authority.expires_at = now + 100;
        authority.discovery_peers = true;
        let assigned: SocketAddr = "1.1.1.1:6881".parse().unwrap();
        let fresh: SocketAddr = "8.8.8.8:6881".parse().unwrap();
        authority.allowed_endpoints.push(Endpoint {
            host: LAN_A,
            protocol: Protocol::Udp,
            address: assigned,
        });
        let a = node_id(&[6; 32]);
        let b = node_id(&[7; 32]);
        let kept = NativePermit::authorize(authority.clone(), &authority).unwrap();
        assert!(
            kept.check_discovery_peer(Protocol::Udp, a, assigned)
                .is_ok()
        );
        assert!(
            kept.check_discovery_peer(Protocol::Udp, b, assigned)
                .is_err()
        );
        let mut narrowed = authority.clone();
        narrowed.allowed_endpoints.pop();
        let permit = NativePermit::authorize(narrowed, &authority).unwrap();
        assert!(
            permit
                .check_discovery_endpoint(Protocol::Udp, assigned)
                .is_err()
        );
        assert!(
            permit
                .check_discovery_peer(Protocol::Udp, a, assigned)
                .is_err()
        );
        assert!(
            permit
                .check_discovery_peer(Protocol::Udp, b, assigned)
                .is_err()
        );
        assert!(
            permit
                .check_discovery_endpoint(Protocol::Udp, fresh)
                .is_ok()
        );
        assert!(permit.check_discovery_peer(Protocol::Udp, b, fresh).is_ok());
        assert!(permit.check_endpoint(Protocol::Udp, fresh).is_err());
        assert!(permit.check_peer(Protocol::Udp, b, fresh).is_err());
    }

    #[cfg(feature = "isolated-kernel-fixture")]
    #[test]
    fn isolated_discovery_roles_have_distinct_bounded_metadata() {
        let base = live(&isolated());
        for ip in ["11.0.0.1", "11.0.0.2", "11.0.0.3"] {
            for port in [6881, 6882, 6883] {
                let address = format!("{ip}:{port}").parse().unwrap();
                assert!(Topology::IsolatedDiscovery.dht_target(address));
                assert!(!Topology::IsolatedDiscovery.peer_target(address));
            }
            for port in [47817, 47819, 47821, 47900, 47915] {
                let address = format!("{ip}:{port}").parse().unwrap();
                assert!(Topology::IsolatedDiscovery.peer_target(address));
                assert!(!Topology::IsolatedDiscovery.dht_target(address));
            }
        }
        let peer = node_id(&[6; 32]);
        let reserved: SocketAddr = "11.0.0.1:47900".parse().unwrap();
        let dynamic: SocketAddr = "11.0.0.2:47915".parse().unwrap();
        let dht = "11.0.0.3:6881".parse().unwrap();
        for (dht_role, peer_role) in [(true, false), (false, true), (true, true)] {
            let mut authority = base.clone();
            authority.public_dht = dht_role;
            authority.discovery_peers = peer_role;
            authority.interfaces[0]
                .addresses
                .push("11.0.0.1".parse().unwrap());
            authority.allowed_endpoints.push(Endpoint {
                host: WORK,
                protocol: Protocol::Udp,
                address: reserved,
            });
            let mut child = authority.clone();
            child.allowed_endpoints.pop();
            let permit = NativePermit::authorize_isolated_fixture(
                child.clone(),
                &authority,
                fixture_facts(),
            )
            .unwrap();
            assert_eq!(permit.check_public_dht_endpoint(dht).is_ok(), dht_role);
            assert_eq!(
                permit
                    .check_discovery_peer(Protocol::Udp, peer, dynamic)
                    .is_ok(),
                peer_role
            );
            assert!(permit.check_endpoint(Protocol::Udp, dynamic).is_err());
            assert!(permit.check_peer(Protocol::Udp, peer, dynamic).is_err());
            assert!(
                permit
                    .check_discovery_peer(Protocol::Udp, [99; 32], dynamic)
                    .is_err()
            );
            assert!(
                permit
                    .check_discovery_peer(Protocol::Tcp, peer, dynamic)
                    .is_err()
            );
            assert!(
                permit
                    .check_discovery_endpoint(Protocol::Udp, reserved)
                    .is_err()
            );
            for target in [
                "11.0.0.1:6880",
                "11.0.0.1:6884",
                "11.0.0.1:47900",
                "11.0.0.4:6881",
                "10.231.0.2:6881",
                "8.8.8.8:6881",
            ] {
                assert!(
                    permit
                        .check_public_dht_endpoint(target.parse().unwrap())
                        .is_err(),
                    "{target}"
                );
            }
            for target in [
                "11.0.0.1:6881",
                "11.0.0.1:47818",
                "11.0.0.1:47916",
                "11.0.0.4:47901",
                "10.231.0.2:47901",
                "8.8.8.8:47901",
            ] {
                assert!(
                    permit
                        .check_discovery_endpoint(Protocol::Udp, target.parse().unwrap())
                        .is_err(),
                    "{target}"
                );
            }
            let mut invalid = child.clone();
            invalid.interfaces[0]
                .addresses
                .push("10.231.0.2".parse().unwrap());
            assert!(
                NativePermit::authorize_isolated_fixture(
                    invalid.clone(),
                    &invalid,
                    fixture_facts()
                )
                .is_err()
            );
            let mut invalid = child.clone();
            invalid.allowed_endpoints[0].address = "10.231.0.2:47900".parse().unwrap();
            assert!(
                NativePermit::authorize_isolated_fixture(
                    invalid.clone(),
                    &invalid,
                    fixture_facts()
                )
                .is_err()
            );
            let mut invalid = child.clone();
            invalid.listeners[0].sources[0].prefix = 8;
            assert!(
                NativePermit::authorize_isolated_fixture(
                    invalid.clone(),
                    &invalid,
                    fixture_facts()
                )
                .is_err()
            );
            let mut denied = authority.clone();
            denied.public_dht = false;
            denied.discovery_peers = false;
            assert!(
                NativePermit::authorize_isolated_fixture(child, &denied, fixture_facts()).is_err()
            );
            permit.close();
            assert!(permit.check_public_dht_endpoint(dht).is_err());
            assert!(
                permit
                    .check_discovery_peer(Protocol::Udp, peer, dynamic)
                    .is_err()
            );
        }
        let old = mint_live(base.clone()).unwrap();
        assert!(old.check_public_dht_endpoint(dht).is_err());
        assert!(
            old.check_discovery_endpoint(Protocol::Udp, dynamic)
                .is_err()
        );
        let mut old_widened = base.clone();
        old_widened.interfaces[0]
            .addresses
            .push("11.0.0.1".parse().unwrap());
        assert!(mint_live(old_widened).is_err());
        let mut parent = base.clone();
        parent.public_dht = true;
        parent.interfaces[0]
            .addresses
            .push("11.0.0.1".parse().unwrap());
        assert!(
            NativePermit::authorize_isolated_fixture(base.clone(), &parent, fixture_facts(),)
                .is_ok()
        );
        let mut child = base.clone();
        child.interfaces[0]
            .addresses
            .push("11.0.0.1".parse().unwrap());
        assert!(NativePermit::authorize_isolated_fixture(child, &parent, fixture_facts()).is_err());
        for (dht, peers) in [(true, false), (false, true)] {
            let mut child = base.clone();
            child.public_dht = dht;
            child.discovery_peers = peers;
            assert!(
                NativePermit::authorize_isolated_fixture(child, &base, fixture_facts()).is_err()
            );
        }
        let mut expired_spec = base.clone();
        expired_spec.public_dht = true;
        expired_spec.discovery_peers = true;
        let tick = Instant::now();
        let expired = NativePermit::mint(
            expired_spec.clone(),
            &expired_spec,
            Topology::IsolatedDiscovery,
            Some(fixture_facts()),
            Duration::from_secs(expired_spec.created_at),
            tick,
            Vec::new(),
        )
        .unwrap();
        assert!(
            expired
                .state_at(
                    tick + Duration::from_secs(expired_spec.expires_at - expired_spec.created_at)
                )
                .is_err()
        );
        assert!(expired.check_public_dht_endpoint(dht).is_err());
        assert!(
            expired
                .check_discovery_peer(Protocol::Udp, peer, dynamic)
                .is_err()
        );
    }

    #[cfg(feature = "isolated-kernel-fixture")]
    #[test]
    fn isolated_discovery_static_dht_port_is_not_mesh_metadata() {
        let mut spec = live(&isolated());
        spec.public_dht = true;
        spec.discovery_peers = true;
        let peer = node_id(&[6; 32]);
        let dht: SocketAddr = "11.0.0.1:6881".parse().unwrap();
        let mesh: SocketAddr = "11.0.0.1:47900".parse().unwrap();
        let loopback = spec.allowed_endpoints[0].address;
        for address in [dht, mesh] {
            spec.allowed_endpoints.push(Endpoint {
                host: WORK,
                protocol: Protocol::Udp,
                address,
            });
        }
        let permit = mint_live(spec).unwrap();
        assert!(permit.check_endpoint(Protocol::Udp, dht).is_ok());
        assert!(permit.check_peer(Protocol::Udp, peer, dht).is_ok());
        assert!(permit.check_discovery_endpoint(Protocol::Udp, dht).is_err());
        assert!(
            permit
                .check_discovery_peer(Protocol::Udp, peer, dht)
                .is_err()
        );
        for address in [mesh, loopback] {
            assert!(
                permit
                    .check_discovery_endpoint(Protocol::Udp, address)
                    .is_ok()
            );
            assert!(
                permit
                    .check_discovery_peer(Protocol::Udp, peer, address)
                    .is_ok()
            );
        }
        permit.close();
        assert!(
            permit
                .check_discovery_endpoint(Protocol::Udp, mesh)
                .is_err()
        );
        assert!(
            permit
                .check_discovery_peer(Protocol::Udp, peer, mesh)
                .is_err()
        );
    }

    #[test]
    fn cgnat_is_not_tailnet_detection_and_old_enum_stays_closed() {
        let mut s = fixture();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        s.created_at = now;
        s.expires_at = now + 100;
        let p = NativePermit::authorize(s.clone(), &s).unwrap();
        let local = s.listeners[0].address;
        let remote = s.allowed_endpoints[0].address;
        assert_eq!(p.check_bind(Protocol::Udp, local).unwrap(), 2);
        assert_eq!(p.check_accept(Protocol::Udp, local, remote).unwrap(), 2);
        assert!(
            p.check_accept(Protocol::Udp, local, "192.168.1.1:4000".parse().unwrap())
                .is_err()
        );
        assert!(p.check_bind(Protocol::Tcp, local).is_err());
        assert!(p.check_identity(node_id(&[6; 32])).is_ok());
        assert!(p.check_identity([99; 32]).is_err());
        assert!(p.check_endpoint(Protocol::Udp, remote).is_ok());
        assert!(p.check_endpoint(Protocol::Tcp, remote).is_err());
        assert!(
            p.check_endpoint(Protocol::Udp, "203.0.113.1:4000".parse().unwrap())
                .is_err()
        );
        assert!(
            p.check_peer(Protocol::Udp, node_id(&[6; 32]), remote)
                .is_ok()
        );
        assert!(
            p.check_peer(Protocol::Udp, node_id(&[7; 32]), remote)
                .is_err()
        );
        assert!(
            p.check_peer(Protocol::Tcp, node_id(&[6; 32]), remote)
                .is_err()
        );
        assert!(p.interface_index("100.64.1.4".parse().unwrap()).is_err());
        assert_eq!(p.network_id(), s.network_id);
        assert_eq!(p.local_node_id(), s.local_node_id);
        assert_eq!(p.cleanup_id(), s.cleanup_id);
        assert!(p.remaining().unwrap() <= Duration::from_secs(100));
        p.charge_bytes(1).unwrap();
        p.charge_control(1).unwrap();
        let lease = p.acquire_connection().unwrap();
        drop(lease);
        assert!(
            crate::transport::NetScope::ControlledPublic
                .ensure_lab()
                .is_err()
        );
        assert!(!crate::transport::NetScope::ControlledPublic.permits_address(remote.ip()));
        p.close();
        assert!(p.check().is_err());
        assert!(p.remaining().is_err());
    }
    #[test]
    fn concurrent_checks_sample_time_under_the_shared_lock() {
        use std::sync::{
            Barrier,
            atomic::{AtomicUsize, Ordering},
        };
        let mut spec = fixture();
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        spec.created_at = wall;
        spec.expires_at = wall + 100;
        let permit = NativePermit::authorize(spec.clone(), &spec).unwrap();
        let barrier = Arc::new(Barrier::new(8));
        let failures = Arc::new(AtomicUsize::new(0));
        let workers: Vec<_> = (0..8)
            .map(|_| {
                let permit = permit.clone();
                let barrier = Arc::clone(&barrier);
                let failures = Arc::clone(&failures);
                std::thread::spawn(move || {
                    for _ in 0..128 {
                        barrier.wait();
                        if permit.check().is_err() {
                            failures.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
        assert_eq!(
            failures.load(Ordering::Relaxed),
            0,
            "concurrent callers must not look like a clock rollback"
        );
    }

    #[test]
    fn poisoned_state_fails_closed() {
        let s = fixture();
        let p = mint(s.clone(), &s).unwrap();
        let c = p.clone();
        let _ = std::thread::spawn(move || {
            let _guard = c.inner.state.lock().unwrap();
            panic!("poison fixture");
        })
        .join();
        assert!(p.check().is_err());
        p.close();
        assert!(p.check().is_err());
    }

    // One isolated host: a single lo interface with both loopback families and three role keys.
    #[cfg(feature = "isolated-kernel-fixture")]
    fn isolated() -> Spec {
        Spec {
            network_id: [1; 32],
            local_node_id: node_id(&[2; 32]),
            pins: Pins {
                source: [3; 32],
                review: [4; 32],
                authorization: [5; 32],
            },
            created_at: 1000,
            expires_at: 1080,
            hosts: vec![
                HostBinding {
                    host: LOCAL,
                    public_key: [2; 32],
                    group: LOCAL_GROUP,
                },
                HostBinding {
                    host: WORK,
                    public_key: [6; 32],
                    group: LOCAL_GROUP,
                },
                HostBinding {
                    host: LAN_A,
                    public_key: [7; 32],
                    group: LOCAL_GROUP,
                },
            ],
            interfaces: vec![Interface {
                name: "lo".into(),
                index: 1,
                addresses: vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()],
            }],
            allowed_endpoints: vec![
                Endpoint {
                    host: WORK,
                    protocol: Protocol::Udp,
                    address: "127.0.0.1:47817".parse().unwrap(),
                },
                Endpoint {
                    host: LAN_A,
                    protocol: Protocol::Udp,
                    address: "[::1]:47819".parse().unwrap(),
                },
            ],
            listeners: vec![
                Listener {
                    protocol: Protocol::Udp,
                    address: "127.0.0.1:47821".parse().unwrap(),
                    sources: vec![Source {
                        network: "127.0.0.1".parse().unwrap(),
                        prefix: 32,
                    }],
                },
                Listener {
                    protocol: Protocol::Udp,
                    address: "[::1]:47821".parse().unwrap(),
                    sources: vec![Source {
                        network: "::1".parse().unwrap(),
                        prefix: 128,
                    }],
                },
            ],
            limits: Limits {
                max_connections: 64,
                max_bytes_per_second: 1_048_576,
                control_objects_per_second: 32,
            },
            cleanup_id: [8; 16],
            public_dht: false,
            discovery_peers: false,
            gateway_mapping: None,
        }
    }

    #[cfg(feature = "isolated-kernel-fixture")]
    fn dht_spec(base: &Spec, addresses: &[(&str, Host)]) -> Spec {
        let mut spec = base.clone();
        for (address, host) in addresses {
            spec.allowed_endpoints.push(Endpoint {
                host: *host,
                protocol: Protocol::Udp,
                address: address.parse().unwrap(),
            });
        }
        spec
    }
    #[cfg(feature = "isolated-kernel-fixture")]
    #[test]
    fn isolated_dht_role_needs_an_explicit_build_list() {
        let base = live(&isolated());
        // Old grants carry no role, so nothing changes for them.
        let plain = mint_live_with(base.clone(), Vec::new()).unwrap();
        assert!(!plain.isolated_dht_role());
        assert!(
            plain
                .check_isolated_dht_endpoint("11.0.0.2:6881".parse().unwrap())
                .is_err()
        );
        assert!(
            plain
                .check_public_dht_endpoint("11.0.0.2:6881".parse().unwrap())
                .is_err()
        );
        // Declaring an isolated DHT endpoint without the build role fails closed.
        let spec = dht_spec(&base, &[("11.0.0.2:6881", WORK)]);
        assert_eq!(
            mint_live_with(spec.clone(), Vec::new())
                .err()
                .unwrap()
                .to_string(),
            "NATIVE_ENDPOINT"
        );

        let enabled = mint_live_with(spec, vec!["11.0.0.2:6881".parse().unwrap()]).unwrap();
        assert!(enabled.isolated_dht_role());
        assert_eq!(
            enabled.isolated_dht_targets(),
            ["11.0.0.2:6881".parse().unwrap()]
        );
        assert!(
            enabled
                .check_isolated_dht_endpoint("11.0.0.2:6881".parse().unwrap())
                .is_ok()
        );
        assert!(
            enabled
                .check_isolated_dht_endpoint("11.0.0.3:6882".parse().unwrap())
                .is_err()
        );
        assert!(
            enabled
                .check_isolated_dht_endpoint("8.8.8.8:6881".parse().unwrap())
                .is_err()
        );
        // The public path is untouched: no public target becomes reachable through the role.
        assert!(
            enabled
                .check_public_dht_endpoint("8.8.8.8:6881".parse().unwrap())
                .is_err()
        );
        assert!(
            enabled
                .check_dht_endpoint("8.8.8.8:6881".parse().unwrap())
                .is_err()
        );
    }
    #[cfg(feature = "isolated-kernel-fixture")]
    #[test]
    fn isolated_dht_rejects_conflicting_and_widening_cases() {
        let base = live(&isolated());
        let spec = dht_spec(&base, &[("11.0.0.2:6881", WORK)]);
        let build = vec!["11.0.0.2:6881".parse().unwrap()];
        // Public and isolated at once is a conflict, never a merge.
        let mut public = spec.clone();
        public.public_dht = true;
        assert_eq!(
            mint_live_with(public, build.clone())
                .err()
                .unwrap()
                .to_string(),
            "NATIVE_ISOLATED_DHT_CONFLICT"
        );
        // The build list must stay inside the isolated testnet shape.
        for bad in ["11.0.0.4:6881", "11.0.0.2:6884", "8.8.8.8:6881"] {
            assert_eq!(
                mint_live_with(spec.clone(), vec![bad.parse().unwrap()])
                    .err()
                    .unwrap()
                    .to_string(),
                "NATIVE_ISOLATED_DHT_SUBSET"
            );
        }
        // A build list entry the request never declares is not a target.
        assert_eq!(
            mint_live_with(spec.clone(), vec!["11.0.0.3:6882".parse().unwrap()])
                .err()
                .unwrap()
                .to_string(),
            "NATIVE_ISOLATED_DHT_SUBSET"
        );
        // Declaring an address under two host labels is ambiguous and rejected outright.
        let mut ambiguous = spec.clone();
        ambiguous.allowed_endpoints.push(Endpoint {
            host: LAN_A,
            protocol: Protocol::Udp,
            address: "11.0.0.2:6881".parse().unwrap(),
        });
        assert_eq!(
            mint_live_with(ambiguous, build).err().unwrap().to_string(),
            "NATIVE_ISOLATED_DHT_AMBIGUOUS"
        );
    }
    #[cfg(feature = "isolated-kernel-fixture")]
    #[test]
    fn isolated_dht_local_source_is_never_a_remote_target() {
        let base = live(&isolated());
        // 11.0.0.1 is this node's own host, so it cannot become a DHT target even when declared.
        let spec = dht_spec(&base, &[("11.0.0.1:6881", LOCAL)]);
        assert_eq!(
            mint_live_with(spec, vec!["11.0.0.1:6881".parse().unwrap()])
                .err()
                .unwrap()
                .to_string(),
            "NATIVE_ISOLATED_DHT_SUBSET"
        );
    }
    #[cfg(feature = "isolated-kernel-fixture")]
    fn fixture_facts() -> Fixture {
        Fixture {
            host_uid: 1000,
            userns: 11,
            netns: 12,
            host_userns: 13,
            host_netns: 14,
        }
    }
    // `check*` sample the real clock, so these specs carry a live (and still bounded) window.
    #[cfg(feature = "isolated-kernel-fixture")]
    fn live(spec: &Spec) -> Spec {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        Spec {
            created_at: now,
            expires_at: now + 80,
            ..spec.clone()
        }
    }
    #[cfg(feature = "isolated-kernel-fixture")]
    fn mint_live(spec: Spec) -> Result<NativePermit> {
        mint_live_with(spec, Vec::new())
    }
    #[cfg(feature = "isolated-kernel-fixture")]
    fn mint_live_with(spec: Spec, isolated_dht: Vec<SocketAddrV4>) -> Result<NativePermit> {
        NativePermit::authorize_isolated_dht_fixture(
            spec.clone(),
            &spec,
            fixture_facts(),
            isolated_dht,
        )
    }
    #[cfg(feature = "isolated-kernel-fixture")]
    #[test]
    fn default_policy_rejects_loopback_even_with_the_fixture_feature() {
        // A live window keeps these rejections about topology, not about the clock.
        let s = live(&isolated());
        let wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        // The same bindings are valid declarations; only the normal topology's address rules reject
        // the loopback interface. No group spelling is re-derived from a host label.
        let normal = s.clone();
        assert!(matches!(
            NativePermit::authorize(normal.clone(), &normal),
            Err(Error::Invalid("NATIVE_INTERFACE_ADDRESS"))
        ));
        assert!(NativePermit::authorize(s.clone(), &s).is_err());
        let normal = |fixture: Option<Fixture>| {
            NativePermit::mint(
                s.clone(),
                &s,
                Topology::Normal,
                fixture,
                wall,
                Instant::now(),
                Vec::new(),
            )
            .is_err()
        };
        assert!(normal(None));
        assert!(normal(Some(fixture_facts())));
        let fixture_err = |facts: Option<Fixture>| {
            NativePermit::mint(
                s.clone(),
                &s,
                Topology::Isolated,
                facts,
                wall,
                Instant::now(),
                Vec::new(),
            )
            .is_err()
        };
        // A fixture permit cannot exist without recorded namespace facts.
        assert!(fixture_err(None));
        assert!(mint_live(s.clone()).is_ok());
        for facts in [
            Fixture {
                host_uid: 0,
                ..fixture_facts()
            },
            Fixture {
                userns: 13,
                ..fixture_facts()
            },
            Fixture {
                netns: 14,
                ..fixture_facts()
            },
            Fixture {
                host_userns: 0,
                ..fixture_facts()
            },
            Fixture {
                host_netns: 0,
                ..fixture_facts()
            },
        ] {
            assert!(fixture_err(Some(facts)));
        }
    }
    #[cfg(feature = "isolated-kernel-fixture")]
    #[test]
    fn isolated_policy_admits_only_the_strict_loopback_subset() {
        let a = live(&isolated());
        assert!(mint_live(a.clone()).is_ok());
        let permit = mint_live(a.clone()).unwrap();
        let local = a.listeners[0].address;
        assert_eq!(permit.check_bind(Protocol::Udp, local).unwrap(), 1);
        assert_eq!(
            permit
                .check_accept(Protocol::Udp, local, "127.0.0.1:47817".parse().unwrap())
                .unwrap(),
            1
        );
        assert!(
            permit
                .check_accept(Protocol::Udp, local, "127.0.0.2:47817".parse().unwrap())
                .is_err()
        );
        assert!(
            permit
                .check_accept(Protocol::Udp, local, "192.0.2.1:47817".parse().unwrap())
                .is_err()
        );
        assert!(permit.check().is_ok());

        let changes: &[fn(&mut Spec)] = &[
            // Nothing but a real loopback device and its local addresses.
            |s| s.interfaces[0].name = "eth0".into(),
            |s| s.interfaces[0].addresses[0] = "192.0.2.1".parse().unwrap(),
            |s| s.interfaces[0].addresses.push("192.0.2.2".parse().unwrap()),
            |s| s.interfaces[0].addresses.push("127.0.0.2".parse().unwrap()),
            |s| s.interfaces.push(s.interfaces[0].clone()),
            // Only UDP on the three reserved ports.
            |s| s.allowed_endpoints[0].protocol = Protocol::Tcp,
            |s| s.allowed_endpoints[0].address.set_port(47818),
            |s| s.allowed_endpoints[0].address.set_port(0),
            |s| s.allowed_endpoints[0].address.set_port(4000),
            |s| s.listeners[0].protocol = Protocol::Tcp,
            |s| s.listeners[0].address.set_port(47818),
            // Exact host sources only, no wildcard or wider prefix.
            |s| s.listeners[0].sources[0].prefix = 8,
            |s| {
                s.listeners[0].sources[0] = Source {
                    network: "0.0.0.0".parse().unwrap(),
                    prefix: 0,
                }
            },
            |s| {
                s.listeners[0].sources[0] = Source {
                    network: "127.0.0.0".parse().unwrap(),
                    prefix: 8,
                }
            },
            |s| {
                s.listeners[1].sources[0] = Source {
                    network: "::".parse().unwrap(),
                    prefix: 0,
                }
            },
            // Three real role keys on one local group, at most 90 seconds.
            |s| s.hosts[1].group = WORK_GROUP,
            |s| {
                s.hosts.pop();
            },
            |s| s.expires_at = s.created_at + 91,
        ];
        for (i, change) in changes.iter().enumerate() {
            let mut s = a.clone();
            change(&mut s);
            assert!(mint_live(s.clone()).is_err(), "isolated {i}");
        }
        // A narrowed subset still mints: fewer endpoints/listeners is not wider authority.
        let mut fixed = a.clone();
        fixed.allowed_endpoints.truncate(1);
        fixed.listeners.truncate(1);
        fixed.limits.max_connections = 2;
        fixed.expires_at = fixed.created_at + 50;
        assert!(mint_live(fixed).is_ok());
    }
    #[cfg(feature = "isolated-kernel-fixture")]
    #[test]
    fn isolated_roles_share_the_protected_local_group_not_a_hardcoded_name() {
        let site = Group::new("site-a").unwrap();
        let mut spec = isolated();
        for host in &mut spec.hosts {
            host.group = site;
        }
        let spec = live(&spec);
        assert!(mint_live(spec.clone()).is_ok());
        // Internally consistent but differently scoped roles are still refused: the protected
        // local group, not any hardcoded spelling, defines the isolated scope.
        let mut other = spec.clone();
        let site = Group::new("site-b").unwrap();
        for host in &mut other.hosts {
            host.group = site;
        }
        assert!(matches!(
            NativePermit::authorize_isolated_fixture(other, &spec, fixture_facts()),
            Err(Error::Invalid("NATIVE_HOST_BINDING"))
        ));
    }
    #[cfg(feature = "isolated-kernel-fixture")]
    #[test]
    fn isolated_permits_keep_shared_budgets_and_sticky_expiry() {
        let a = isolated();
        let t = Instant::now();
        let wall = Duration::from_secs(1000);
        let p = NativePermit::mint(
            a.clone(),
            &a,
            Topology::Isolated,
            Some(fixture_facts()),
            wall,
            t,
            Vec::new(),
        )
        .unwrap();
        let c = p.clone();
        p.charge_at(1_048_576, false, t).unwrap();
        assert!(c.charge_at(1, false, t).is_err());
        p.charge_at(32, true, t).unwrap();
        assert!(c.charge_at(1, true, t).is_err());
        let later = t + Duration::from_millis(1);
        let lease = p.acquire_connection_at(later).unwrap();
        assert!(c.acquire_connection_at(later).is_ok());
        drop(lease);
        assert!(c.state_at(t + Duration::from_secs(80)).is_err());
        // Expiry is sticky: the shared state stays closed for every holder and every clock.
        assert!(p.state_at(later).is_err());
    }
}
