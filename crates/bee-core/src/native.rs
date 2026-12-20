//! Host transport declarations and the capability that bounds a Mesh node's I/O.
//!
//! A [`Spec`] is pure metadata: the protected configuration declares which hosts, interfaces,
//! endpoints and listeners a node may use, and nothing here opens a socket or attests an OS
//! fact. [`NativePermit`] turns one independently authorized `Spec` into a shared capability
//! with a bounded rate, and [`NativePermit`] is the allowlist implementation of
//! [`TransportPolicy`](crate::policy::TransportPolicy).
//!
//! Address safety is unconditional: every declared target must be a unicast address with a
//! non-zero port, and the public DHT block list always excludes special-use ranges. Anything
//! narrower than that — an allowlist that names particular peers — only ever *reduces* what a
//! node may do.
//!
//! The isolated kernel fixture lives behind the `isolated-kernel-fixture` feature: fixtures can
//! still declare loopback-only topologies there, while no production build can reach them.
pub use crate::policy::Limits;
use crate::policy::{
    UNIT, capacity_bytes, capacity_control, refill, require, spend, spend_datagram,
};
use crate::{Error, NetworkId, NodeId, Result, identity::node_id, prefix::Prefix};
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(feature = "isolated-kernel-fixture")]
mod fixture;
mod mapping;
#[cfg(feature = "isolated-kernel-fixture")]
pub use mapping::FIXTURE_UPNP_PORTS;
pub use mapping::{GatewayMapping, MappingProtocol};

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
    fn parse(value: &str, field: &'static str) -> Result<Self> {
        let bytes = value.as_bytes();
        require(
            !bytes.is_empty()
                && bytes.len() <= LABEL_MAX
                && bytes.iter().all(|byte| label_byte(*byte)),
            Error::Decode(crate::DecodeError::InvalidValue {
                field,
                reason: "expected 1 to 32 ASCII letters, digits, dots, underscores, or hyphens",
            }),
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
        Label::parse(value, "native host label").map(Self)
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
        Label::parse(value, "native group label").map(Self)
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

/// One declared host topology with its exact bounds and budgets.
///
/// Every optional field is optional on purpose: a deployment that has no fixed provenance
/// review, no cleanup identifier and no expiry declares `None` and is bounded by its rate and
/// address rules instead. Absent optional facts are never inferred.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spec {
    pub network_id: NetworkId,
    pub local_node_id: NodeId,
    /// Independently established provenance of this declaration, when one exists.
    pub pins: Option<Pins>,
    /// UNIX seconds at which the declaration was made, when the declaration tracks it.
    pub created_at: Option<u64>,
    /// UNIX seconds after which the declaration is void; `None` never expires.
    pub expires_at: Option<u64>,
    pub hosts: Vec<HostBinding>,
    pub interfaces: Vec<Interface>,
    /// Declared peer endpoints. An empty list means "no fixed allowlist": every declared host
    /// is then admissible at any unicast address, and the rate limits do the bounding.
    pub allowed_endpoints: Vec<Endpoint>,
    pub listeners: Vec<Listener>,
    pub limits: Limits,
    /// Identifier the operator uses to find this declaration's cleanup records, if any.
    pub cleanup_id: Option<[u8; 16]>,
    /// Independently authorized public DHT target metadata; not a socket permission.
    pub public_dht: bool,
    /// Independently authorized dynamic public IPv4 UDP peer metadata.
    pub discovery_peers: bool,
    /// Independent gateway mapping metadata; not an I/O capability.
    pub gateway_mapping: Option<GatewayMapping>,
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

/// Address shape for a declared interface, endpoint or source: a concrete unicast address a
/// host can own. Wildcards, multicast groups, IPv4 limited broadcast, IPv6 link-local addresses
/// and IPv4-mapped aliases are refused; loopback, private, shared and global unicast are not,
/// because each of them is a legitimate local address on some host.
///
/// Which of those a *rendezvous* target may use is a separate rule: see
/// [`public_dht_target`], which excludes every special-use block including loopback.
fn usable_ip(ip: IpAddr) -> bool {
    if ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(ip) => !ip.is_link_local() && !ip.is_broadcast(),
        IpAddr::V6(ip) => !ip.is_unicast_link_local() && ip.to_ipv4_mapped().is_none(),
    }
}

/// A declared tuple: a [`usable_ip`] address, a non-zero port and no IPv6 scope or flow
/// annotation (a scoped address names a local interface, not a remote target).
pub(crate) fn usable_socket(address: SocketAddr) -> bool {
    usable_ip(address.ip())
        && address.port() != 0
        && match address {
            SocketAddr::V6(v) => v.scope_id() == 0 && v.flowinfo() == 0,
            SocketAddr::V4(_) => true,
        }
}

/// Recorded identity of an isolated namespace pair; metadata only, granting no capability.
///
/// Only a build with the `isolated-kernel-fixture` feature can populate a permit with these facts.
#[cfg(any(test, feature = "isolated-kernel-fixture"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fixture {
    pub host_uid: u32,
    pub userns: u64,
    pub netns: u64,
    pub host_userns: u64,
    pub host_netns: u64,
}

/// Where declared facts may live.
///
/// `Normal` is the production topology. The isolated variants exist only in a build that carries
/// the fixture feature, and no production constructor can select one.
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
    /// Whether a declared interface or source address is inside this topology.
    fn ip(self, ip: IpAddr) -> bool {
        match self {
            Self::Normal => usable_ip(ip),
            #[cfg(feature = "isolated-kernel-fixture")]
            Self::Isolated => fixture::isolated_ip(ip),
            #[cfg(feature = "isolated-kernel-fixture")]
            Self::IsolatedDiscovery | Self::IsolatedMapping { .. } => {
                fixture::isolated_ip(ip) || fixture::discovery_ip(ip)
            }
        }
    }
    /// Whether a declared tuple is inside this topology.
    fn socket(self, address: SocketAddr) -> bool {
        match self {
            Self::Normal => usable_socket(address),
            #[cfg(feature = "isolated-kernel-fixture")]
            Self::Isolated => fixture::isolated_socket(address),
            #[cfg(feature = "isolated-kernel-fixture")]
            Self::IsolatedDiscovery | Self::IsolatedMapping { discovery: true } => {
                fixture::discovery_socket(address)
            }
            #[cfg(feature = "isolated-kernel-fixture")]
            Self::IsolatedMapping { discovery: false } => fixture::mapping_socket(address),
        }
    }
    /// Whether a declared transport is inside this topology. The production topology carries
    /// no transport rule; a fixture reproduces one UDP experiment, so it declares only UDP.
    fn protocol(self, protocol: Protocol) -> bool {
        #[cfg(feature = "isolated-kernel-fixture")]
        if self.is_isolated() {
            return protocol == Protocol::Udp;
        }
        let _ = protocol;
        true
    }
    /// Whether a declared listener source is inside this topology; the production topology
    /// carries no extra source rule beyond [`Source::valid`].
    fn source(self, source: &Source) -> bool {
        #[cfg(feature = "isolated-kernel-fixture")]
        if self.is_isolated() {
            return fixture::source(source);
        }
        let _ = source;
        true
    }
    /// Whether a public DHT target is reachable from this topology.
    fn dht_target(self, address: SocketAddrV4) -> bool {
        if !public_dht_target(address) || !usable_socket(SocketAddr::V4(address)) {
            return false;
        }
        match self {
            Self::Normal => true,
            #[cfg(feature = "isolated-kernel-fixture")]
            Self::Isolated | Self::IsolatedMapping { discovery: false } => false,
            #[cfg(feature = "isolated-kernel-fixture")]
            Self::IsolatedDiscovery | Self::IsolatedMapping { discovery: true } => {
                fixture::dht_target(address)
            }
        }
    }
    /// Whether a dynamic discovery peer target is reachable from this topology.
    fn peer_target(self, address: SocketAddrV4) -> bool {
        if !public_dht_target(address) || !usable_socket(SocketAddr::V4(address)) {
            return false;
        }
        match self {
            Self::Normal => true,
            #[cfg(feature = "isolated-kernel-fixture")]
            Self::Isolated | Self::IsolatedMapping { discovery: false } => false,
            #[cfg(feature = "isolated-kernel-fixture")]
            Self::IsolatedDiscovery | Self::IsolatedMapping { discovery: true } => {
                fixture::peer_target(address)
            }
        }
    }
    /// Whether a target named without an allowlist entry is admissible. The production
    /// topology bounds only the address shape; a fixture stays inside its reserved sandbox.
    fn wildcard_target(self, remote: SocketAddr) -> bool {
        #[cfg(feature = "isolated-kernel-fixture")]
        if self.is_isolated() {
            return self.socket(remote);
        }
        crate::transport::is_unicast_target(remote)
    }
    /// Whether a discovery precheck may name this address as a static target.
    fn discovery_static_target(self, address: SocketAddr) -> bool {
        #[cfg(feature = "isolated-kernel-fixture")]
        if self.is_isolated() {
            return fixture::discovery_static_target(address);
        }
        let _ = address;
        true
    }
    /// Every role of an isolated fixture must stay in the declared local group.
    fn check_host_groups(self, spec: &Spec, local: &HostBinding) -> Result<()> {
        #[cfg(feature = "isolated-kernel-fixture")]
        if self.is_isolated() {
            return fixture::check_host_groups(spec, local);
        }
        let _ = (spec, local);
        Ok(())
    }
    /// A fixture may only declare the loopback device it actually owns.
    fn check_interface_name(self, name: &str) -> Result<()> {
        #[cfg(feature = "isolated-kernel-fixture")]
        if self.is_isolated() {
            return fixture::check_interface_name(name);
        }
        let _ = name;
        Ok(())
    }
    #[cfg(feature = "isolated-kernel-fixture")]
    fn is_isolated(self) -> bool {
        !matches!(self, Self::Normal)
    }
}

/// A recorded namespace pair must match the topology that was selected, and it must describe
/// two real, distinct, unprivileged namespaces.
#[cfg(any(test, feature = "isolated-kernel-fixture"))]
fn check_namespace(topology: Topology, fixture: Option<Fixture>) -> Result<()> {
    #[cfg(feature = "isolated-kernel-fixture")]
    {
        if topology.is_isolated() != fixture.is_some() {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "fixture namespace",
                reason: "invalid namespace identity",
            }));
        }
        if let Some(facts) = fixture {
            require(
                facts.valid(),
                Error::Decode(crate::DecodeError::InvalidValue {
                    field: "fixture namespace",
                    reason: "invalid namespace identity",
                }),
            )?;
        }
        Ok(())
    }
    #[cfg(not(feature = "isolated-kernel-fixture"))]
    {
        let _ = topology;
        require(
            fixture.is_none(),
            Error::Decode(crate::DecodeError::InvalidValue {
                field: "fixture namespace",
                reason: "invalid namespace identity",
            }),
        )
    }
}

/// The isolated DHT role is a build-level capability; a production build never declares one.
fn isolated_remote_candidates(spec: &Spec, topology: Topology) -> Result<Vec<SocketAddrV4>> {
    #[cfg(feature = "isolated-kernel-fixture")]
    {
        fixture::isolated_remote_candidates(spec, topology)
    }
    #[cfg(not(feature = "isolated-kernel-fixture"))]
    {
        let _ = (spec, topology);
        Ok(Vec::new())
    }
}

/// An isolated authorization must describe the same topology role as the request it authorizes.
fn authority_topology(
    topology: Topology,
    request: &Spec,
    authority: &Spec,
    isolated_dht: &[SocketAddrV4],
) -> Result<Topology> {
    #[cfg(feature = "isolated-kernel-fixture")]
    {
        fixture::authority_topology(topology, request, authority, isolated_dht)
    }
    #[cfg(not(feature = "isolated-kernel-fixture"))]
    {
        let _ = (request, authority, isolated_dht);
        Ok(topology)
    }
}

#[cfg(feature = "isolated-kernel-fixture")]
fn ip_bits(ip: IpAddr) -> (u128, u8) {
    match ip {
        IpAddr::V4(v) => (u32::from(v) as u128, 32),
        IpAddr::V6(v) => (u128::from(v), 128),
    }
}
impl Source {
    fn valid(&self) -> bool {
        Prefix::new(self.network, self.prefix).is_some()
            && !matches!(self.network, IpAddr::V6(v) if v.to_ipv4_mapped().is_some())
    }
    fn contains(&self, ip: IpAddr) -> bool {
        Prefix::new(self.network, self.prefix).is_some_and(|prefix| prefix.contains(ip))
    }
    fn subset_of(&self, parent: &Self) -> bool {
        self.prefix >= parent.prefix && parent.contains(self.network)
    }
}

/// Validate one declaration against its own topology.
///
/// The rules are shape and bound checks only: identifiers that are declared must be non-zero,
/// every address must be a unicast target this topology allows, and the counts and budgets
/// must stay inside their documented ceilings.
fn validate(spec: &Spec, topology: Topology) -> Result<()> {
    require(
        spec.network_id != [0; 6]
            && spec.local_node_id != [0; 32]
            && spec.pins.as_ref().is_none_or(|pins| {
                pins.source != [0; 32] && pins.review != [0; 32] && pins.authorization != [0; 32]
            })
            && spec
                .cleanup_id
                .is_none_or(|cleanup_id| cleanup_id != [0; 16]),
        Error::Decode(crate::DecodeError::InvalidValue {
            field: "native identifiers",
            reason: "a required identifier is zero",
        }),
    )?;
    if let (Some(created_at), Some(expires_at)) = (spec.created_at, spec.expires_at) {
        require(
            expires_at > created_at,
            Error::Decode(crate::DecodeError::InvalidValue {
                field: "native validity window",
                reason: "expiry must follow creation",
            }),
        )?;
    }
    require(
        (1..=64).contains(&spec.hosts.len()),
        Error::Decode(crate::DecodeError::OutOfRange {
            field: "native host count",
            actual: spec.hosts.len() as u64,
        }),
    )?;
    let mut host_names = BTreeSet::new();
    let mut keys = BTreeSet::new();
    for host in &spec.hosts {
        require(
            host.public_key != [0; 32]
                && host_names.insert(host.host)
                && keys.insert(host.public_key),
            Error::Decode(crate::DecodeError::InvalidValue {
                field: "native host binding",
                reason: "invalid, duplicate, or not authorized",
            }),
        )?;
    }
    // The protected configuration names this node's own identity; a declaration that omits it
    // could not attribute any local socket to a host, so it fails closed.
    let local = spec
        .hosts
        .iter()
        .find(|host| node_id(&host.public_key) == spec.local_node_id)
        .ok_or(Error::Decode(crate::DecodeError::InvalidValue {
            field: "native local identity",
            reason: "no matching declared host",
        }))?;
    topology.check_host_groups(spec, local)?;
    require(
        (1..=32).contains(&spec.interfaces.len()),
        Error::Decode(crate::DecodeError::OutOfRange {
            field: "native interface count",
            actual: spec.interfaces.len() as u64,
        }),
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
                && names.insert(&iface.name)
                && indices.insert(iface.index)
                && (1..=16).contains(&iface.addresses.len()),
            Error::Decode(crate::DecodeError::InvalidValue {
                field: "native interface",
                reason: "invalid or duplicate declaration",
            }),
        )?;
        topology.check_interface_name(&iface.name)?;
        for ip in &iface.addresses {
            require(
                topology.ip(*ip) && addresses.insert(*ip),
                Error::Decode(crate::DecodeError::InvalidValue {
                    field: "native interface address",
                    reason: "invalid or duplicate address",
                }),
            )?;
        }
    }
    require(
        spec.allowed_endpoints.len() <= 512,
        Error::Decode(crate::DecodeError::OutOfRange {
            field: "native endpoint count",
            actual: spec.allowed_endpoints.len() as u64,
        }),
    )?;
    let mut endpoints = BTreeSet::new();
    for endpoint in &spec.allowed_endpoints {
        require(
            topology.socket(endpoint.address)
                && topology.protocol(endpoint.protocol)
                && host_names.contains(&endpoint.host)
                && endpoints.insert(endpoint),
            Error::Decode(crate::DecodeError::InvalidValue {
                field: "native endpoint",
                reason: "invalid or duplicate declaration",
            }),
        )?;
    }
    require(
        spec.listeners.len() <= 8,
        Error::Decode(crate::DecodeError::OutOfRange {
            field: "native listener count",
            actual: spec.listeners.len() as u64,
        }),
    )?;
    let mut listeners = BTreeSet::new();
    for listener in &spec.listeners {
        require(
            topology.socket(listener.address)
                && topology.protocol(listener.protocol)
                && addresses.contains(&listener.address.ip())
                && listeners.insert((listener.protocol, listener.address))
                && (1..=4).contains(&listener.sources.len()),
            Error::Decode(crate::DecodeError::InvalidValue {
                field: "native listener",
                reason: "invalid or duplicate declaration",
            }),
        )?;
        let mut sources = BTreeSet::new();
        for source in &listener.sources {
            require(
                source.valid()
                    && source.network.is_ipv4() == listener.address.is_ipv4()
                    && topology.source(source)
                    && sources.insert(source),
                Error::Decode(crate::DecodeError::InvalidValue {
                    field: "native listener source",
                    reason: "invalid, duplicate, or wrong address family",
                }),
            )?;
        }
    }
    mapping::validate(spec, topology)?;
    spec.limits.validate()
}

/// Every declared host binding must appear verbatim in the protected configuration: the same
/// label, identity key and group. A label never implies a group on its own, so the protected
/// configuration stays the only authority over which scopes exist.
fn protected_hosts(spec: &Spec, authority: &Spec) -> Result<()> {
    require(
        spec.hosts.iter().all(|host| authority.hosts.contains(host)),
        Error::Rpc(crate::RpcFailure::PermissionDenied),
    )
}
fn subset(spec: &Spec, authority: &Spec) -> Result<()> {
    require(
        spec.network_id == authority.network_id
            && spec.local_node_id == authority.local_node_id
            && spec.pins == authority.pins
            && spec.cleanup_id == authority.cleanup_id
            // A child may live at most as long as its authority: a bounded authority closes
            // every unbounded child, and an unbounded authority bounds nothing.
            && match (spec.expires_at, authority.expires_at) {
                (None, Some(_)) => false,
                (Some(child), Some(parent)) => child <= parent,
                _ => true,
            }
            && match (spec.created_at, authority.created_at) {
                (None, Some(_)) => false,
                (Some(child), Some(parent)) => child >= parent,
                _ => true,
            },
        Error::Rpc(crate::RpcFailure::PermissionDenied),
    )?;
    require(
        spec.interfaces.iter().all(|i| {
            authority.interfaces.iter().any(|a| {
                i.name == a.name
                    && i.index == a.index
                    && i.addresses.iter().all(|v| a.addresses.contains(v))
            })
        }) && spec.listeners.iter().all(|l| {
            authority.listeners.iter().any(|a| {
                l.protocol == a.protocol
                    && l.address == a.address
                    && l.sources
                        .iter()
                        .all(|s| a.sources.iter().any(|p| s.subset_of(p)))
            })
        }) && (!spec.public_dht || authority.public_dht)
            && (!spec.discovery_peers || authority.discovery_peers)
            && mapping::subset(
                spec.gateway_mapping.as_ref(),
                authority.gateway_mapping.as_ref(),
            )
            && spec.limits.max_connections <= authority.limits.max_connections
            && spec.limits.max_bytes_per_second <= authority.limits.max_bytes_per_second
            && spec.limits.control_objects_per_second
                <= authority.limits.control_objects_per_second,
        Error::Rpc(crate::RpcFailure::PermissionDenied),
    )?;
    // Endpoint authority is one of two rules, never a set that silently becomes the wider one.
    //
    // * An empty authority list is the widest rule a declaration has: every declared identity may
    //   use any unicast target, so any concrete list under it only narrows it.
    // * A non-empty authority list names exactly those tuples, so a child may only drop entries.
    //
    // The empty child list is the escalation to refuse: under a restricted authority it would
    // turn "these tuples" into "any unicast target", which is strictly wider than the authority.
    let endpoints_contained = authority.allowed_endpoints.is_empty()
        || spec
            .allowed_endpoints
            .iter()
            .all(|e| authority.allowed_endpoints.contains(e));
    require(
        endpoints_contained
            && (!spec.allowed_endpoints.is_empty() || authority.allowed_endpoints.is_empty()),
        Error::Rpc(crate::RpcFailure::PermissionDenied),
    )
}

/// Shared native-test capability; it grants neither membership nor socket ownership.
///
/// The permit is the allowlist implementation of
/// [`TransportPolicy`](crate::policy::TransportPolicy): its `check_*` methods revalidate the
/// shared lease, so a closed permit denies every later call at every entry point.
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
    #[cfg(any(test, feature = "isolated-kernel-fixture"))]
    fixture: Option<Fixture>,
    /// Monotonic expiry; `None` means the permit never expires.
    deadline: Option<Instant>,
    closed: AtomicBool,
    state: Mutex<State>,
}
struct State {
    last_tick: Instant,
    connections: u16,
    bytes: u128,
    control: u128,
}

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
            .map_err(|error| Error::Io(std::io::Error::other(error)))?;
        Self::authorize_at(spec, authority, wall, Instant::now())
    }
    /// Isolated fixture without the isolated DHT role; the common case.
    #[cfg(any(test, feature = "isolated-kernel-fixture"))]
    pub fn authorize_isolated_fixture(
        spec: Spec,
        authority: &Spec,
        fixture: Fixture,
    ) -> Result<Self> {
        Self::authorize_isolated_dht_fixture(spec, authority, fixture, Vec::new())
    }
    /// Isolated fixture whose build authorization enabled the isolated DHT role.
    ///
    /// Without the fixture feature this entry point is available only in unit tests, where
    /// it fails closed instead of silently downgrading to the production topology.
    #[cfg(any(test, feature = "isolated-kernel-fixture"))]
    pub fn authorize_isolated_dht_fixture(
        spec: Spec,
        authority: &Spec,
        fixture: Fixture,
        isolated_dht: Vec<SocketAddrV4>,
    ) -> Result<Self> {
        #[cfg(not(feature = "isolated-kernel-fixture"))]
        {
            let _ = (spec, authority, fixture, isolated_dht);
            Err(Error::Rpc(crate::RpcFailure::Unsupported))
        }
        #[cfg(feature = "isolated-kernel-fixture")]
        {
            let wall = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|error| Error::Io(std::io::Error::other(error)))?;
            let topology = fixture::isolated_for(&spec, !isolated_dht.is_empty());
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
            #[cfg(any(test, feature = "isolated-kernel-fixture"))]
            None,
            wall,
            tick,
            Vec::new(),
        )
    }
    /// Build one shared permit from a validated declaration pair.
    ///
    /// `wall` is sampled exactly once by the caller and converted into a monotonic deadline
    /// here, so a later wall-clock step cannot retire a live permit.
    fn mint(
        spec: Spec,
        authority: &Spec,
        topology: Topology,
        #[cfg(any(test, feature = "isolated-kernel-fixture"))] fixture: Option<Fixture>,
        wall: Duration,
        tick: Instant,
        isolated_dht: Vec<SocketAddrV4>,
    ) -> Result<Self> {
        #[cfg(any(test, feature = "isolated-kernel-fixture"))]
        check_namespace(topology, fixture)?;
        let authority_topology = authority_topology(topology, &spec, authority, &isolated_dht)?;
        validate(authority, authority_topology)?;
        validate(&spec, topology)?;
        protected_hosts(&spec, authority)?;
        subset(&spec, authority)?;
        // The isolated DHT role is a build-level capability with a strict three-level subset:
        // declared targets, authorization targets, and the build list.
        #[cfg(feature = "isolated-kernel-fixture")]
        if !isolated_dht.is_empty() {
            require(
                !spec.public_dht && !authority.public_dht,
                Error::Rpc(crate::RpcFailure::Conflict),
            )?;
            let declared = isolated_remote_candidates(&spec, topology)?;
            let allowed = isolated_remote_candidates(authority, authority_topology)?;
            let build = isolated_dht.iter().copied().collect::<BTreeSet<_>>();
            require(
                build.len() == isolated_dht.len()
                    && build.iter().all(|address| topology.dht_target(*address))
                    && declared.iter().all(|address| allowed.contains(address))
                    && allowed.iter().all(|address| build.contains(address))
                    && declared.iter().all(|address| build.contains(address)),
                Error::Rpc(crate::RpcFailure::PermissionDenied),
            )?;
            require(
                !declared.is_empty(),
                Error::Rpc(crate::RpcFailure::PermissionDenied),
            )?;
        }
        if let Some(created_at) = spec.created_at {
            require(
                wall >= Duration::from_secs(created_at),
                Error::ManagementState(crate::ManagementStateError::IssuedInFuture),
            )?;
        }
        let deadline = match spec.expires_at {
            Some(expires_at) => {
                require(
                    wall < Duration::from_secs(expires_at),
                    Error::ManagementState(crate::ManagementStateError::Expired),
                )?;
                Some(
                    tick.checked_add(Duration::from_secs(expires_at) - wall)
                        .ok_or(Error::Rpc(crate::RpcFailure::Internal))?,
                )
            }
            None => None,
        };
        let state = State {
            last_tick: tick,
            connections: 0,
            bytes: capacity_bytes(spec.limits),
            control: capacity_control(spec.limits),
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
                #[cfg(any(test, feature = "isolated-kernel-fixture"))]
                fixture,
                deadline,
                closed: AtomicBool::new(false),
                state: Mutex::new(state),
            }),
        })
    }
    fn state(&self) -> Result<MutexGuard<'_, State>> {
        let state = self
            .inner
            .state
            .lock()
            .map_err(|_| Error::Transport(crate::TransportError::PolicyPoisoned))?;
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
            .map_err(|_| Error::Transport(crate::TransportError::PolicyPoisoned))?;
        self.advance(state, tick)
    }
    /// Sample the lease at `tick`, refilling the shared buckets first.
    ///
    /// A monotonic clock that stepped backwards (a VM suspend/resume, for example) rebases the
    /// baseline and keeps running: only an explicit [`NativePermit::close`] or a declared
    /// deadline retires a live permit.
    fn advance<'a>(
        &self,
        mut state: MutexGuard<'a, State>,
        tick: Instant,
    ) -> Result<MutexGuard<'a, State>> {
        self.check_at(tick)?;
        if tick >= state.last_tick {
            let elapsed = tick.duration_since(state.last_tick).as_nanos();
            let State { bytes, control, .. } = &mut *state;
            refill(bytes, control, self.inner.spec.limits, elapsed);
        }
        state.last_tick = tick;
        Ok(state)
    }
    fn check_at(&self, tick: Instant) -> Result<()> {
        if self.inner.deadline.is_some_and(|deadline| tick >= deadline) {
            self.inner.closed.store(true, Ordering::Release);
        }
        require(
            !self.inner.closed.load(Ordering::Acquire),
            Error::Transport(crate::TransportError::PolicyClosed),
        )
    }
    pub fn check(&self) -> Result<()> {
        require(
            !self.inner.state.is_poisoned(),
            Error::Transport(crate::TransportError::PolicyPoisoned),
        )?;
        self.check_at(Instant::now())
    }
    pub fn close(&self) {
        // 保留与在途写操作的互斥；只读授权检查无需等待字节桶。
        let _guard = self.inner.state.lock();
        self.inner.closed.store(true, Ordering::Release);
    }
    /// Declared DHT role metadata only; actual operations must recheck the lease.
    pub fn public_dht(&self) -> bool {
        self.inner.spec.public_dht
    }
    /// Declared dynamic peer role metadata only; this does not establish a peer identity.
    pub fn discovery_peers(&self) -> bool {
        self.inner.spec.discovery_peers
    }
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
            Error::Rpc(crate::RpcFailure::PermissionDenied),
        )
    }
    pub fn check_public_dht_endpoint(&self, remote: SocketAddrV4) -> Result<()> {
        self.check()?;
        require(
            self.inner.spec.public_dht && self.inner.topology.dht_target(remote),
            Error::Rpc(crate::RpcFailure::PermissionDenied),
        )
    }
    /// Immutable declared metadata; observing it does not authorize an OS operation.
    pub fn interfaces(&self) -> &[Interface] {
        &self.inner.spec.interfaces
    }
    /// Recorded isolated-namespace identity; `Some` only for a fixture permit.
    #[cfg(any(test, feature = "isolated-kernel-fixture"))]
    pub fn fixture(&self) -> Option<&Fixture> {
        self.inner.fixture.as_ref()
    }
    pub fn network_id(&self) -> NetworkId {
        self.inner.spec.network_id
    }
    pub fn local_node_id(&self) -> NodeId {
        self.inner.spec.local_node_id
    }
    /// Declared cleanup identifier; `None` when the declaration carries none.
    pub fn cleanup_id(&self) -> Option<[u8; 16]> {
        self.inner.spec.cleanup_id
    }
    /// Immutable shared control ceiling; reading it does not spend or grant any I/O credit.
    pub fn control_objects_per_second(&self) -> u16 {
        self.inner.spec.limits.control_objects_per_second
    }
    /// Declared ceilings of this permit; metadata only.
    pub fn limits(&self) -> Limits {
        self.inner.spec.limits
    }
    /// Remaining monotonic lease: `None` when the permit has no deadline.
    pub fn remaining(&self) -> Result<Option<Duration>> {
        let state = self.state()?;
        Ok(self
            .inner
            .deadline
            .map(|deadline| deadline.saturating_duration_since(state.last_tick)))
    }
    /// Declared start of the declaration's validity window, when it records one.
    pub fn created_at(&self) -> Option<u64> {
        self.inner.spec.created_at
    }
    /// Declared end of the declaration's validity window, when it records one.
    pub fn expires_at(&self) -> Option<u64> {
        self.inner.spec.expires_at
    }
    /// Whether this permit declares no deadline and therefore never retires on its own.
    ///
    /// An unbounded declaration is a supported production shape (`--policy FILE` without a
    /// window); naming it here lets an operator see that nothing but an explicit close ends it.
    pub fn is_unbounded(&self) -> bool {
        self.inner.deadline.is_none()
    }
    pub fn interface_index(&self, address: IpAddr) -> Result<u32> {
        self.check()?;
        self.inner
            .spec
            .interfaces
            .iter()
            .find(|i| i.addresses.contains(&address))
            .map(|i| i.index)
            .ok_or(Error::Rpc(crate::RpcFailure::PermissionDenied))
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
            Error::Rpc(crate::RpcFailure::PermissionDenied),
        )?;
        self.interface_index(local.ip())
    }
    /// Select a separate DHT listener on the exact mesh IP, not just on its interface.
    /// Other mesh IPs on the same device may each declare their own source (and self-endpoint)
    /// without introducing ambiguity. This only selects metadata; the caller checks the mesh FD.
    pub fn dht_source_for_mesh(&self, mesh: SocketAddrV4) -> Result<SocketAddrV4> {
        self.check()?;
        require(
            self.inner.spec.public_dht || !self.inner.isolated_dht.is_empty(),
            Error::Rpc(crate::RpcFailure::PermissionDenied),
        )?;
        require(
            mesh.port() != 0,
            Error::Path(crate::PathError::UnknownEndpoint),
        )?;
        let spec = &self.inner.spec;
        let local_host = spec
            .hosts
            .iter()
            .find(|host| node_id(&host.public_key) == spec.local_node_id)
            .ok_or(Error::Path(crate::PathError::UnknownEndpoint))?
            .host;
        let mut candidates = spec.allowed_endpoints.iter().filter_map(|endpoint| {
            let SocketAddr::V4(address) = endpoint.address else {
                return None;
            };
            (endpoint.protocol == Protocol::Udp
                && address.ip() == mesh.ip()
                && address != mesh
                && endpoint.host == local_host
                && spec.listeners.iter().any(|listener| {
                    listener.protocol == Protocol::Udp && listener.address == endpoint.address
                }))
            .then_some(address)
        });
        let source = candidates
            .next()
            .ok_or(Error::Path(crate::PathError::UnknownEndpoint))?;
        require(
            candidates.next().is_none(),
            Error::Rpc(crate::RpcFailure::Conflict),
        )?;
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
            Error::Rpc(crate::RpcFailure::PermissionDenied),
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
            Error::Rpc(crate::RpcFailure::PermissionDenied),
        )
    }
    /// Destination allowlist only, for pre-auth replies/probes; not a peer identity proof.
    ///
    /// An empty declaration list is not a wildcard: it still requires a unicast target and a
    /// declared host, and the shared rate limits remain the only responsible bound.
    fn datagram_denied() -> Error {
        Error::Transport(crate::TransportError::PolicyDatagramDenied)
    }
    pub fn check_endpoint(&self, protocol: Protocol, remote: SocketAddr) -> Result<()> {
        self.check()?;
        if self.inner.spec.allowed_endpoints.is_empty() {
            require(
                self.inner.topology.wildcard_target(remote),
                Self::datagram_denied(),
            )?;
            return Ok(());
        }
        require(
            self.inner
                .spec
                .allowed_endpoints
                .iter()
                .any(|endpoint| endpoint.protocol == protocol && endpoint.address == remote),
            Self::datagram_denied(),
        )
    }
    pub fn check_peer(&self, protocol: Protocol, peer: NodeId, remote: SocketAddr) -> Result<()> {
        self.check()?;
        if self.inner.spec.allowed_endpoints.is_empty() {
            return self.check_peer_any(peer, remote);
        }
        let mut endpoints = self
            .inner
            .spec
            .allowed_endpoints
            .iter()
            .filter(|endpoint| endpoint.protocol == protocol && endpoint.address == remote);
        let first = endpoints.next().ok_or_else(Self::datagram_denied)?;
        require(
            std::iter::once(first).chain(endpoints).any(|endpoint| {
                self.inner
                    .spec
                    .hosts
                    .iter()
                    .any(|host| host.host == endpoint.host && node_id(&host.public_key) == peer)
            }),
            Error::Rpc(crate::RpcFailure::PermissionDenied),
        )
    }
    /// Unlisted-peer authority: a declared identity plus a unicast target this topology allows.
    fn check_peer_any(&self, peer: NodeId, remote: SocketAddr) -> Result<()> {
        require(
            self.inner.topology.wildcard_target(remote),
            Self::datagram_denied(),
        )?;
        require(
            self.inner
                .spec
                .hosts
                .iter()
                .any(|host| node_id(&host.public_key) == peer),
            Error::Rpc(crate::RpcFailure::PermissionDenied),
        )
    }
    /// Discovery metadata precheck, not permission to send or accept on a listener.
    /// Source CIDRs, membership and Cookie/Noise/READY remain separate requirements.
    pub fn check_discovery_endpoint(&self, protocol: Protocol, remote: SocketAddr) -> Result<()> {
        self.check()?;
        require(
            self.inner.topology.discovery_static_target(remote),
            Error::Rpc(crate::RpcFailure::PermissionDenied),
        )?;
        if self.check_endpoint(protocol, remote).is_ok() {
            return Ok(());
        }
        self.check()?;
        require(
            self.dynamic_discovery_target(protocol, remote),
            Error::Rpc(crate::RpcFailure::PermissionDenied),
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
            Error::Rpc(crate::RpcFailure::PermissionDenied),
        )?;
        if self.check_peer(protocol, peer, remote).is_ok() {
            return Ok(());
        }
        self.check()?;
        require(
            (self.dynamic_discovery_target(protocol, remote) || self.is_dynamic_peer(remote))
                && self
                    .inner
                    .spec
                    .hosts
                    .iter()
                    .any(|host| node_id(&host.public_key) == peer),
            Error::Rpc(crate::RpcFailure::PermissionDenied),
        )
    }
    /// Whether an empty declaration list makes `remote` a declared dynamic peer target.
    fn is_dynamic_peer(&self, remote: SocketAddr) -> bool {
        self.inner.spec.discovery_peers
            && self.inner.spec.allowed_endpoints.is_empty()
            && self.inner.topology.wildcard_target(remote)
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
            Self::datagram_denied(),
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
        if state.connections >= self.inner.spec.limits.max_connections {
            return Err(Error::Transport(
                crate::TransportError::NativeConnectionLimited,
            ));
        }
        state.connections += 1;
        Ok(ConnectionLease {
            inner: Arc::clone(&self.inner),
        })
    }
    pub fn charge_bytes(&self, amount: usize) -> Result<()> {
        let mut state = self.state()?;
        spend(
            &mut state.bytes,
            amount,
            crate::TransportError::NativeRateLimited,
        )
    }
    pub fn charge_control(&self, amount: usize) -> Result<()> {
        let mut state = self.state()?;
        spend(
            &mut state.control,
            amount,
            crate::TransportError::NativeRateLimited,
        )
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
        let State { bytes, control, .. } = state;
        spend_datagram(
            bytes,
            control,
            amount,
            crate::TransportError::NativeRateLimited,
        )
    }
    #[cfg(test)]
    fn charge_at(&self, amount: usize, control: bool, tick: Instant) -> Result<()> {
        let mut state = self.state_at(tick)?;
        let balance = if control {
            &mut state.control
        } else {
            &mut state.bytes
        };
        spend(balance, amount, crate::TransportError::NativeRateLimited)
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
        mut write: impl FnMut() -> std::io::Result<usize>,
    ) -> Result<std::io::Result<usize>> {
        self.reserve_write(self.state()?, amount, &mut write)
    }
    #[cfg(test)]
    fn with_write_budget_at(
        &self,
        amount: usize,
        tick: Instant,
        mut write: impl FnMut() -> std::io::Result<usize>,
    ) -> Result<std::io::Result<usize>> {
        self.reserve_write(self.state_at(tick)?, amount, &mut write)
    }
    fn reserve_write(
        &self,
        mut state: MutexGuard<'_, State>,
        amount: usize,
        write: &mut dyn FnMut() -> std::io::Result<usize>,
    ) -> Result<std::io::Result<usize>> {
        // Reserve the complete attempt before the syscall: a hard bound needs no later charge.
        spend(
            &mut state.bytes,
            amount,
            crate::TransportError::NativeRateLimited,
        )?;
        let result = write();
        let sent = match &result {
            Ok(sent) if *sent > amount => {
                self.inner.closed.store(true, Ordering::Release);
                return Err(Error::Transport(crate::TransportError::PolicyWriteOverflow));
            }
            Ok(sent) => *sent,
            Err(_) => 0,
        };
        state.bytes = state
            .bytes
            .saturating_add((amount - sent) as u128 * UNIT)
            .min(capacity_bytes(self.inner.spec.limits));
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
            network_id: [1; 6],
            local_node_id: node_id(&[2; 32]),
            pins: Some(Pins {
                source: [3; 32],
                review: [4; 32],
                authorization: [5; 32],
            }),
            created_at: Some(1000),
            expires_at: Some(1100),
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
            cleanup_id: Some([8; 16]),
            public_dht: false,
            discovery_peers: false,
            gateway_mapping: None,
        }
    }
    fn mint(s: Spec, a: &Spec) -> Result<NativePermit> {
        NativePermit::authorize_at(s, a, Duration::from_secs(1000), Instant::now())
    }
    /// A declaration whose timestamps are relative to the real clock, for `check*` calls.
    #[cfg(feature = "isolated-kernel-fixture")]
    fn live(spec: &Spec) -> Spec {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        Spec {
            created_at: Some(now),
            expires_at: Some(now + 80),
            ..spec.clone()
        }
    }
    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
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
                Err(Error::Rpc(crate::RpcFailure::PermissionDenied))
            ));
        }
        // The identity key and the label are matched exactly in both directions.
        let mut key = config.clone();
        key.hosts[1].public_key = [9; 32];
        assert!(matches!(
            mint(key, &config),
            Err(Error::Rpc(crate::RpcFailure::PermissionDenied))
        ));
        let mut label = config.clone();
        label.hosts[0].host = WORK;
        assert!(matches!(
            mint(label, &config),
            Err(Error::Rpc(crate::RpcFailure::PermissionDenied))
        ));
        // Endpoints may only name a host the protected configuration declared.
        let mut endpoint = config.clone();
        endpoint.allowed_endpoints[0].host = WORK;
        assert!(matches!(
            mint(endpoint.clone(), &endpoint),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "native endpoint",
                ..
            }))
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
            |s| s.network_id = [0; 6],
            |s| s.local_node_id = [0; 32],
            |s| s.pins.as_mut().unwrap().source = [0; 32],
            |s| s.pins.as_mut().unwrap().review = [0; 32],
            |s| s.pins.as_mut().unwrap().authorization = [0; 32],
            |s| s.cleanup_id = Some([0; 16]),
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
            |s| s.interfaces[0].addresses[0] = "0.0.0.0".parse().unwrap(),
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
            |s| s.limits.max_connections = crate::policy::MAX_CONNECTIONS + 1,
            |s| s.limits.max_bytes_per_second = 0,
            |s| s.limits.max_bytes_per_second = crate::policy::MAX_BYTES_PER_SECOND + 1,
            |s| s.limits.control_objects_per_second = 0,
            |s| {
                s.limits.control_objects_per_second =
                    crate::policy::MAX_CONTROL_OBJECTS_PER_SECOND + 1
            },
            |s| s.expires_at = s.created_at,
        ];
        for (i, change) in changes.iter().enumerate() {
            let mut s = fixture();
            change(&mut s);
            assert!(mint(s.clone(), &s).is_err(), "mutation {i}");
            assert!(mint(fixture(), &s).is_err(), "authority {i}");
        }
        // A declaration that already expired, or has not been made yet, is refused up front.
        for expires_at in [Some(1000), Some(999)] {
            let mut s = fixture();
            s.expires_at = expires_at;
            assert!(matches!(
                mint(s.clone(), &s),
                Err(Error::Decode(crate::DecodeError::InvalidValue {
                    field: "native validity window",
                    ..
                })) | Err(Error::ManagementState(crate::ManagementStateError::Expired))
                    | Err(Error::ManagementState(
                        crate::ManagementStateError::IssuedInFuture
                    ))
            ));
        }
        let mut future = fixture();
        future.created_at = Some(1001);
        future.expires_at = Some(1200);
        assert!(matches!(
            mint(future.clone(), &future),
            Err(Error::ManagementState(
                crate::ManagementStateError::IssuedInFuture
            ))
        ));
        // A window is optional, but when both ends are declared they must be strictly ordered:
        // an inverted or empty window is a malformed declaration, never "unbounded".
        for (created_at, expires_at) in [(Some(1100), Some(1000)), (Some(1000), Some(1000))] {
            let mut inverted = fixture();
            inverted.created_at = created_at;
            inverted.expires_at = expires_at;
            assert!(matches!(
                mint(inverted.clone(), &inverted),
                Err(Error::Decode(crate::DecodeError::InvalidValue {
                    field: "native validity window",
                    ..
                }))
            ));
        }
        // A half-declared window is still bounded: an expiry with no start and a start with no
        // expiry keep the `NATIVE_TIME` checks meaningful instead of silently becoming unbounded.
        let mut no_start = fixture();
        no_start.created_at = None;
        assert!(mint(no_start.clone(), &no_start).is_ok());
        assert_eq!(
            mint(no_start.clone(), &no_start).unwrap().expires_at(),
            Some(1100)
        );
        assert!(!mint(no_start.clone(), &no_start).unwrap().is_unbounded());
        let mut no_end = fixture();
        no_end.expires_at = None;
        assert!(mint(no_end.clone(), &no_end).is_ok());
        let unbounded = mint(no_end.clone(), &no_end).unwrap();
        assert!(unbounded.is_unbounded());
        assert_eq!(unbounded.remaining().unwrap(), None);
        assert_eq!(unbounded.expires_at(), None);
        assert_eq!(unbounded.created_at(), Some(1000));
        for ip in [
            "0.0.0.0",
            "169.254.1.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "fe80::1",
            "ff02::1",
            "::ffff:100.64.1.3",
        ] {
            assert!(!usable_ip(ip.parse().unwrap()), "{ip}");
        }
        // Loopback, private, shared and global unicast are all declarable host addresses.
        for ip in [
            "127.0.0.1",
            "::1",
            "10.0.0.1",
            "100.64.1.2",
            "192.168.1.1",
            "8.8.8.8",
            "::1",
            "fd00::1",
            "2001:db8::1",
        ] {
            assert!(usable_ip(ip.parse().unwrap()), "{ip}");
        }
        // ... while a public DHT peer still refuses a loopback target.
        assert!(!public_dht_target("127.0.0.1:6881".parse().unwrap()));
        assert!(!public_dht_target("100.64.1.3:6881".parse().unwrap()));
        assert!(public_dht_target("8.8.8.8:6881".parse().unwrap()));
        for (flow, scope) in [(1, 0), (0, 2)] {
            let a = std::net::SocketAddrV6::new("2001:db8::1".parse().unwrap(), 4000, flow, scope);
            assert!(!usable_socket(SocketAddr::V6(a)));
        }
        // Port 0 stays refused; any real service port is an ordinary declaration.
        assert!(!usable_socket("100.64.1.3:0".parse().unwrap()));
        assert!(usable_socket("100.64.1.3:47818".parse().unwrap()));
    }

    #[test]
    fn optional_declaration_fields_are_optional_and_always_bounded() {
        // A deployment without fixed provenance, cleanup identifier or expiry still mints: its
        // bounds are the address rules and the shared rate ceilings.
        let mut s = fixture();
        s.pins = None;
        s.cleanup_id = None;
        s.created_at = None;
        s.expires_at = None;
        let permit = mint(s.clone(), &s).unwrap();
        assert_eq!(permit.cleanup_id(), None);
        assert_eq!(permit.remaining().unwrap(), None);
        // A permit with no deadline stays alive; only `close` retires it.
        permit.check().unwrap();
        let later = Instant::now() + Duration::from_secs(86_400);
        drop(permit.state_at(later).unwrap());
        permit.close();
        assert!(matches!(
            permit.check(),
            Err(Error::Transport(crate::TransportError::PolicyClosed))
        ));
        // Declared optional facts still may not be zero.
        let mut zero = fixture();
        zero.cleanup_id = Some([0; 16]);
        assert!(matches!(
            mint(zero.clone(), &zero),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "native identifiers",
                ..
            }))
        ));
        // An undeclared expiry is not a way to outlive a bounded authority.
        let mut bounded = fixture();
        bounded.expires_at = None;
        assert!(mint(bounded, &fixture()).is_err());
        // ... and an authority that declares no window bounds nothing, so a bounded child is
        // an ordinary subset of it.
        let mut unbounded = fixture();
        unbounded.created_at = None;
        unbounded.expires_at = None;
        assert!(mint(fixture(), &unbounded).is_ok());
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
            |s| s.network_id = [9; 6],
            |s| s.cleanup_id = Some([9; 16]),
            |s| s.pins.as_mut().unwrap().source = [9; 32],
            |s| s.pins.as_mut().unwrap().review = [9; 32],
            |s| s.pins.as_mut().unwrap().authorization = [9; 32],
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
            |s| s.allowed_endpoints.clear(),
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
            |s| s.created_at = Some(999),
            |s| s.expires_at = Some(1101),
            |s| s.expires_at = None,
        ];
        for (i, change) in changes.iter().enumerate() {
            let mut s = a.clone();
            change(&mut s);
            assert!(mint(s, &a).is_err(), "subset {i}");
        }
        let mut s = a.clone();
        s.hosts.pop();
        s.expires_at = Some(1050);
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
    fn empty_endpoint_list_bounds_by_address_shape_only() {
        let mut s = fixture();
        s.allowed_endpoints.clear();
        s.listeners.clear();
        s.discovery_peers = true;
        let permit = mint(s.clone(), &s).unwrap();
        let peer = node_id(&[6; 32]);
        let unknown = node_id(&[9; 32]);
        for address in [
            "100.64.1.3:4000",
            "8.8.8.8:6881",
            "203.0.113.9:443",
            "127.0.0.1:4000",
            "[2001:db8::9]:443",
        ] {
            let address: SocketAddr = address.parse().unwrap();
            assert!(
                permit.check_endpoint(Protocol::Udp, address).is_ok(),
                "{address}"
            );
            assert!(
                permit.check_peer(Protocol::Udp, peer, address).is_ok(),
                "{address}"
            );
            assert!(
                permit
                    .check_discovery_endpoint(Protocol::Udp, address)
                    .is_ok(),
                "{address}"
            );
            assert!(
                permit
                    .check_discovery_peer(Protocol::Udp, peer, address)
                    .is_ok(),
                "{address}"
            );
            // An undeclared identity is still refused, and a wildcard target too.
            assert!(
                permit.check_peer(Protocol::Udp, unknown, address).is_err(),
                "{address}"
            );
            assert!(
                permit
                    .check_discovery_peer(Protocol::Udp, unknown, address)
                    .is_err(),
                "{address}"
            );
        }
        for address in [
            "0.0.0.0:4000",
            "255.255.255.255:4000",
            "224.0.0.1:4000",
            "8.8.8.8:0",
            "[::]:4000",
            "[ff02::1]:4000",
        ] {
            let address: SocketAddr = address.parse().unwrap();
            assert!(
                matches!(
                    permit.check_endpoint(Protocol::Udp, address),
                    Err(Error::Transport(
                        crate::TransportError::PolicyDatagramDenied
                    ))
                ),
                "{address}"
            );
            assert!(
                matches!(
                    permit.check_peer(Protocol::Udp, peer, address),
                    Err(Error::Transport(
                        crate::TransportError::PolicyDatagramDenied
                    ))
                ),
                "{address}"
            );
        }
        // Without an allowlist the discovery precheck is the same address-shape rule, with or
        // without the dynamic role.
        s.discovery_peers = false;
        let permit = mint(s.clone(), &s).unwrap();
        assert!(
            permit
                .check_discovery_peer(Protocol::Udp, peer, "8.8.8.8:6881".parse().unwrap())
                .is_ok()
        );
        assert!(
            permit
                .check_discovery_peer(Protocol::Udp, peer, "224.0.0.1:6881".parse().unwrap())
                .is_err()
        );
    }

    #[test]
    fn an_empty_endpoint_list_is_not_inherited_from_a_restricted_authority() {
        // A restricted authority names one exact tuple; a child that empties the list would turn
        // "no fixed allowlist" into a rule that admits every unicast target, so `subset` must
        // refuse that direction.
        let authority = fixture();
        let peer = node_id(&authority.hosts[1].public_key);
        let local = authority.listeners[0].address;
        let restricted = authority.allowed_endpoints[0].address;
        let parent = mint(authority.clone(), &authority).unwrap();
        assert!(parent.check_peer(Protocol::Udp, peer, restricted).is_ok());
        assert!(
            parent
                .check_peer(Protocol::Udp, peer, "8.8.8.8:6881".parse().unwrap())
                .is_err()
        );
        assert!(parent.check_bind(Protocol::Udp, local).is_ok());

        let mut child = authority.clone();
        child.allowed_endpoints.clear();
        assert!(matches!(
            mint(child, &authority),
            Err(Error::Rpc(crate::RpcFailure::PermissionDenied))
        ));

        // The opposite direction stays authorized: an unrestricted authority already permits
        // every unicast target, so pinning one tuple narrows it instead of widening it.
        let mut unrestricted = authority;
        unrestricted.allowed_endpoints.clear();
        let parent = mint(unrestricted.clone(), &unrestricted).unwrap();
        assert!(
            parent
                .check_peer(Protocol::Udp, peer, "8.8.8.8:6881".parse().unwrap())
                .is_ok()
        );
        let mut pinned = unrestricted.clone();
        pinned.allowed_endpoints.push(Endpoint {
            host: pinned.hosts[1].host,
            protocol: Protocol::Udp,
            address: restricted,
        });
        let permit = mint(pinned, &unrestricted).unwrap();
        assert!(permit.check_peer(Protocol::Udp, peer, restricted).is_ok());
        assert!(
            permit
                .check_peer(Protocol::Udp, peer, "8.8.8.8:6881".parse().unwrap())
                .is_err()
        );
    }

    #[test]
    fn dht_target_refusal_preserves_lease_and_rate_budget_refills() {
        let mut spec = fixture();
        let wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        spec.created_at = Some(wall.as_secs());
        spec.expires_at = Some(spec.created_at.unwrap() + 100);
        spec.public_dht = true;
        let tick = Instant::now();
        let permit = NativePermit::authorize_at(spec.clone(), &spec, wall, tick).unwrap();
        // Port 0 stays refused, while any real service port is an ordinary DHT port.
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
        let now = now_secs();
        spec.created_at = Some(now);
        spec.expires_at = Some(now + 100);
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
            Err(Error::Rpc(crate::RpcFailure::Conflict))
        ));
        let closed = permit(&spec);
        closed.close();
        assert!(closed.dht_source_for_mesh(mesh).is_err());
    }

    #[test]
    fn dht_sources_are_independent_per_mesh_ip_on_one_or_two_interfaces() {
        for second_interface in [false, true] {
            let mut spec = fixture();
            let now = now_secs();
            spec.created_at = Some(now);
            spec.expires_at = Some(now + 100);
            spec.public_dht = true;
            let first: SocketAddrV4 = "100.64.1.2:4000".parse().unwrap();
            let second: SocketAddrV4 = if second_interface {
                "100.64.2.2:4000"
            } else {
                "100.64.1.4:4000"
            }
            .parse()
            .unwrap();
            if second_interface {
                spec.interfaces.push(Interface {
                    name: "eth1".into(),
                    index: 3,
                    addresses: vec![IpAddr::V4(*second.ip())],
                });
            } else {
                spec.interfaces[0].addresses.push(IpAddr::V4(*second.ip()));
            }
            for mesh in [first, second] {
                let source = SocketAddrV4::new(*mesh.ip(), 4001);
                for address in [mesh, source].map(SocketAddr::V4) {
                    spec.allowed_endpoints.push(Endpoint {
                        host: LOCAL,
                        protocol: Protocol::Udp,
                        address,
                    });
                    if address != spec.listeners[0].address {
                        spec.listeners.push(Listener {
                            address,
                            ..spec.listeners[0].clone()
                        });
                    }
                }
            }
            let permit = NativePermit::authorize(spec.clone(), &spec).unwrap();
            for (mesh, index) in [(first, 2), (second, if second_interface { 3 } else { 2 })] {
                let source = permit.dht_source_for_mesh(mesh).unwrap();
                assert_eq!(source, SocketAddrV4::new(*mesh.ip(), 4001));
                assert_eq!(
                    permit
                        .check_bind(Protocol::Udp, SocketAddr::V4(source))
                        .unwrap(),
                    index
                );
            }
        }
    }

    #[test]
    fn outbound_only_permit_has_no_listener_authority() {
        let mut spec = fixture();
        let wall = now_secs();
        spec.created_at = Some(wall);
        spec.expires_at = Some(wall + 100);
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
        let wall = now_secs();
        spec.created_at = Some(wall);
        spec.expires_at = Some(wall + 100);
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
        // The window is half-open: minting is admissible from `created_at` until, but not
        // including, `expires_at`.
        for wall in [999, 1100, 1101] {
            assert!(
                NativePermit::authorize_at(s.clone(), &s, Duration::from_secs(wall), t).is_err()
            );
        }
        assert!(NativePermit::authorize_at(s.clone(), &s, Duration::from_secs(1000), t).is_ok());
        assert!(NativePermit::authorize_at(s.clone(), &s, Duration::from_secs(1099), t).is_ok());
        // The mint wall becomes one monotonic deadline. Expiry is sticky and shared by every
        // clone, so no later observation can revive the lease.
        let p = NativePermit::authorize_at(s.clone(), &s, w, t).unwrap();
        let c = p.clone();
        assert!(p.state_at(t + Duration::from_secs(100)).is_err());
        assert!(c.state_at(t).is_err());
        // A lease that has not expired tolerates a backward tick; one that has expired stays
        // closed, because expiry retires the shared state instead of the next sample.
        let p = NativePermit::authorize_at(s.clone(), &s, w, t).unwrap();
        drop(p.state_at(t + Duration::from_secs(1)).unwrap());
        drop(p.state_at(t).unwrap());
        assert!(p.state_at(t + Duration::from_secs(100)).is_err());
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
        let remaining = p.remaining().unwrap().unwrap();
        assert!(remaining <= Duration::from_secs(100));
        assert!(remaining > Duration::from_secs(90));
        assert!(p.state_at(t + Duration::from_secs(100)).is_err());
        assert!(p.state_at(t).is_err());
    }

    #[test]
    fn monotonic_clock_rollback_rebases_instead_of_closing() {
        let mut s = fixture();
        s.expires_at = None;
        let t = Instant::now();
        let p = NativePermit::authorize_at(s.clone(), &s, Duration::from_secs(1000), t).unwrap();
        // A suspend/resume can hand back an earlier `Instant`. The baseline moves back and the
        // permit keeps running; it does not become `NATIVE_CLOSED` and it does not refill.
        p.charge_at(10, false, t + Duration::from_secs(5)).unwrap();
        let rolled_back = t + Duration::from_secs(1);
        drop(p.state_at(rolled_back).unwrap());
        assert_eq!(p.state_at(rolled_back).unwrap().last_tick, rolled_back);
        // The byte bucket still holds the credit it had before the rollback.
        assert!(p.charge_at(1, false, rolled_back).is_err());
        // Control credit is untouched by the rollback for the same reason.
        p.charge_at(2, true, t + Duration::from_secs(10)).unwrap();
        assert!(p.charge_at(1, true, rolled_back).is_err());
        p.charge_at(1, true, t + Duration::from_secs(11)).unwrap();
        // A bounded permit still expires on its own deadline after a rollback.
        let bounded = mint(fixture(), &fixture()).unwrap();
        assert!(bounded.state_at(t + Duration::from_secs(1)).is_ok());
        let rolled = t - Duration::from_secs(1);
        drop(bounded.state_at(rolled).unwrap());
        assert!(bounded.state_at(t + Duration::from_secs(150)).is_err());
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
        assert!(matches!(
            error,
            Error::Transport(crate::TransportError::NativeRateLimited)
        ));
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
            Some(Error::Transport(crate::TransportError::PolicyWriteOverflow))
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
        let now = now_secs();
        base.created_at = Some(now);
        base.expires_at = Some(now + 100);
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
                Err(Error::Transport(
                    crate::TransportError::PolicyDatagramDenied
                ))
            ));
            assert!(matches!(
                permit.check_peer(Protocol::Udp, peer, public),
                Err(Error::Transport(
                    crate::TransportError::PolicyDatagramDenied
                ))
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
    }

    #[test]
    fn authority_reservations_survive_child_endpoint_removal() {
        let mut authority = fixture();
        let now = now_secs();
        authority.created_at = Some(now);
        authority.expires_at = Some(now + 100);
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

    #[test]
    fn cgnat_is_not_confused_with_a_declared_peer_and_identity_is_allowlisted() {
        let mut s = fixture();
        let now = now_secs();
        s.created_at = Some(now);
        s.expires_at = Some(now + 100);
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
        assert_eq!(p.cleanup_id(), Some([8; 16]));
        assert!(p.remaining().unwrap().unwrap() <= Duration::from_secs(100));
        p.charge_bytes(1).unwrap();
        p.charge_control(1).unwrap();
        let lease = p.acquire_connection().unwrap();
        drop(lease);
        // The shared address space stays distinguishable from an ordinary private address.
        assert!(crate::transport::is_shared_address_space(
            "100.64.1.3".parse().unwrap()
        ));
        assert!(!crate::transport::is_shared_address_space(
            "192.168.1.1".parse().unwrap()
        ));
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
        let wall = now_secs();
        spec.created_at = Some(wall);
        spec.expires_at = Some(wall + 100);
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
            network_id: [1; 6],
            local_node_id: node_id(&[2; 32]),
            pins: None,
            created_at: Some(1000),
            expires_at: Some(1080),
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
            cleanup_id: None,
            public_dht: false,
            discovery_peers: false,
            gateway_mapping: None,
        }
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
    fn mint_live(spec: Spec) -> Result<NativePermit> {
        mint_live_with(spec, Vec::new())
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
            // A dynamic target is never an ordinary peer target: only the discovery precheck
            // admits it, so `check_peer` stays closed for the same tuple.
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
            for invalid in [
                |s: &mut Spec| {
                    s.interfaces[0]
                        .addresses
                        .push("10.231.0.2".parse().unwrap())
                },
                |s: &mut Spec| s.allowed_endpoints[0].address = "10.231.0.2:47900".parse().unwrap(),
                |s: &mut Spec| s.listeners[0].sources[0].prefix = 8,
            ] {
                let mut invalid_spec = child.clone();
                invalid(&mut invalid_spec);
                assert!(
                    NativePermit::authorize_isolated_fixture(
                        invalid_spec.clone(),
                        &invalid_spec,
                        fixture_facts()
                    )
                    .is_err()
                );
            }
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
    }

    #[cfg(feature = "isolated-kernel-fixture")]
    #[test]
    fn isolated_discovery_static_port_is_not_mesh_metadata() {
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
        assert!(matches!(
            mint_live_with(spec.clone(), Vec::new()),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "native endpoint",
                ..
            }))
        ));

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
        assert!(
            enabled
                .check_dht_endpoint("11.0.0.2:6881".parse().unwrap())
                .is_ok()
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
        assert!(matches!(
            mint_live_with(public, build.clone()),
            Err(Error::Rpc(crate::RpcFailure::Conflict))
        ));
        // The build list must stay inside the isolated testnet shape.
        for bad in ["11.0.0.4:6881", "11.0.0.2:6884", "8.8.8.8:6881"] {
            assert!(matches!(
                mint_live_with(spec.clone(), vec![bad.parse().unwrap()]),
                Err(Error::Rpc(crate::RpcFailure::PermissionDenied))
            ));
        }
        // A build list entry the request never declares is not a target.
        assert!(matches!(
            mint_live_with(spec.clone(), vec!["11.0.0.3:6882".parse().unwrap()]),
            Err(Error::Rpc(crate::RpcFailure::PermissionDenied))
        ));
        // Declaring an address under two host labels is ambiguous and rejected outright.
        let mut ambiguous = spec.clone();
        ambiguous.allowed_endpoints.push(Endpoint {
            host: LAN_A,
            protocol: Protocol::Udp,
            address: "11.0.0.2:6881".parse().unwrap(),
        });
        assert!(matches!(
            mint_live_with(ambiguous, build),
            Err(Error::Rpc(crate::RpcFailure::Conflict))
        ));
    }

    #[cfg(feature = "isolated-kernel-fixture")]
    #[test]
    fn isolated_dht_local_source_is_never_a_remote_target() {
        let base = live(&isolated());
        // 11.0.0.1 is this node's own host, so it cannot become a DHT target even when declared.
        let spec = dht_spec(&base, &[("11.0.0.1:6881", LOCAL)]);
        assert!(matches!(
            mint_live_with(spec, vec!["11.0.0.1:6881".parse().unwrap()]),
            Err(Error::Rpc(crate::RpcFailure::PermissionDenied))
        ));
    }

    #[cfg(not(feature = "isolated-kernel-fixture"))]
    #[test]
    fn fixture_authorization_fails_closed_without_the_feature() {
        let spec = fixture();
        let facts = Fixture {
            host_uid: 1000,
            userns: 11,
            netns: 12,
            host_userns: 13,
            host_netns: 14,
        };
        assert!(matches!(
            NativePermit::authorize_isolated_fixture(spec.clone(), &spec, facts),
            Err(Error::Rpc(crate::RpcFailure::Unsupported))
        ));
        assert!(mint(spec.clone(), &spec).unwrap().fixture().is_none());
    }

    #[cfg(feature = "isolated-kernel-fixture")]
    #[test]
    fn normal_topology_is_independent_of_the_fixture_feature() {
        // A live window keeps these refusals about topology, not about the clock.
        let s = live(&isolated());
        let wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        // The same loopback bindings are ordinary declarations for the production topology:
        // carrying the fixture feature must not narrow what a real deployment may declare.
        assert!(NativePermit::authorize(s.clone(), &s).is_ok());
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
        };
        let permit = normal(None).expect("the production topology needs no namespace facts");
        assert!(permit.fixture().is_none());
        // Recorded namespace facts are a fixture fact, not a production one: a production
        // topology that carries them would claim an isolation it never checked.
        assert!(normal(Some(fixture_facts())).is_err());
        // A fixture permit cannot exist without recorded namespace facts, and the recorded
        // facts must describe two real, distinct, unprivileged namespaces.
        assert!(matches!(
            NativePermit::mint(
                s.clone(),
                &s,
                Topology::Isolated,
                None,
                wall,
                Instant::now(),
                Vec::new(),
            ),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "fixture namespace",
                reason: "invalid namespace identity"
            }))
        ));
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
            assert!(matches!(
                NativePermit::mint(
                    s.clone(),
                    &s,
                    Topology::Isolated,
                    Some(facts),
                    wall,
                    Instant::now(),
                    Vec::new(),
                ),
                Err(Error::Decode(crate::DecodeError::InvalidValue {
                    field: "fixture namespace",
                    reason: "invalid namespace identity"
                }))
            ));
        }
    }

    #[cfg(feature = "isolated-kernel-fixture")]
    #[test]
    fn isolated_policy_admits_only_the_strict_loopback_subset() {
        let a = live(&isolated());
        assert!(mint_live(a.clone()).is_ok());
        let permit = mint_live(a.clone()).unwrap();
        assert_eq!(permit.fixture(), Some(&fixture_facts()));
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
            // Three real role keys on one local group.
            |s| s.hosts[1].group = WORK_GROUP,
            |s| s.hosts[0].public_key = [0; 32],
            |s| {
                s.hosts.pop();
            },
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
            Err(Error::Rpc(crate::RpcFailure::PermissionDenied))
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
        assert!(p.acquire_connection_at(later).is_ok());
        assert!(c.acquire_connection_at(later).is_ok());
        assert!(c.state_at(t + Duration::from_secs(80)).is_err());
        // Expiry is sticky: the shared state stays closed for every holder and every clock.
        assert!(p.state_at(later).is_err());
    }
}
