//! Fixed-build native permit loader. This module performs no network I/O.
#[cfg(feature = "isolated-kernel-fixture")]
use mesh_core::native::FIXTURE_UPNP_PORTS;
use mesh_core::native::{
    Endpoint, GatewayMapping, Group, Host, HostBinding, Interface, Limits, Listener,
    MappingProtocol, NativePermit, Pins, Protocol, Source, Spec,
};
use mesh_core::{Error, NetworkId, NodeId, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
#[cfg(any(test, feature = "isolated-kernel-fixture"))]
use std::ffi::CStr;
#[cfg(test)]
use std::ffi::CString;
use std::fs::OpenOptions;
use std::io::Read;
#[cfg(any(test, feature = "isolated-kernel-fixture"))]
use std::net::Ipv6Addr;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

mod discovery;
mod interface;
use interface::kernel;
#[cfg(test)]
mod mapping_tests;

const MAX_JSON: usize = 64 * 1024;
fn require(ok: bool, code: &'static str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Error::Invalid(code))
    }
}
fn hex<const N: usize>(value: &str) -> Result<[u8; N]> {
    require(
        value.len() == N * 2
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "NATIVE_HEX",
    )?;
    let mut out = [0; N];
    for (i, pair) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let digit = |b| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
        out[i] = digit(pair[0]) * 16 + digit(pair[1]);
    }
    require(out != [0; N], "NATIVE_ZERO_ID")?;
    Ok(out)
}
fn parse<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    require(bytes.len() <= MAX_JSON, "NATIVE_JSON_SIZE")?;
    serde_json::from_slice(bytes).map_err(|_| Error::Invalid("NATIVE_JSON"))
}
fn ip(value: &str) -> Result<IpAddr> {
    value.parse().map_err(|_| Error::Invalid("NATIVE_IP"))
}
fn socket(value: &str) -> Result<SocketAddr> {
    value.parse().map_err(|_| Error::Invalid("NATIVE_SOCKET"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPermit {
    version: u8,
    purpose: String,
    network_id: String,
    local_node_id: String,
    source_manifest_sha256: String,
    review_sha256: String,
    operator_authorization_sha256: String,
    created_at: u64,
    expires_at: u64,
    hosts: Vec<RawHost>,
    interfaces: Vec<RawInterface>,
    allowed_endpoints: Vec<RawEndpoint>,
    listeners: Vec<RawListener>,
    max_connections: u16,
    max_bytes_per_second: u64,
    control_objects_per_second: u16,
    cleanup_id: String,
    #[serde(default)]
    public_dht: bool,
    #[serde(default)]
    discovery_peers: bool,
    #[serde(default)]
    gateway_mapping: Option<RawGatewayMapping>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAuthorization {
    version: u8,
    purpose: String,
    source_manifest_sha256: String,
    network_id: String,
    created_at: u64,
    expires_at: u64,
    hosts: Vec<RawHost>,
    subjects: Vec<RawSubject>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSubject {
    local_node_id: String,
    interfaces: Vec<RawInterface>,
    allowed_endpoints: Vec<RawEndpoint>,
    listeners: Vec<RawListener>,
    max_connections: u16,
    max_bytes_per_second: u64,
    control_objects_per_second: u16,
    cleanup_id: String,
    #[serde(default)]
    public_dht: bool,
    #[serde(default)]
    discovery_peers: bool,
    #[serde(default)]
    gateway_mapping: Option<RawGatewayMapping>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGatewayMapping {
    gateway: String,
    mesh: String,
    protocols: Vec<RawMappingProtocol>,
    upnp_http_ports: Vec<u16>,
}

#[derive(Deserialize)]
enum RawMappingProtocol {
    #[serde(rename = "pcp")]
    Pcp,
    #[serde(rename = "nat-pmp")]
    NatPmp,
    #[serde(rename = "upnp")]
    Upnp,
}

impl RawGatewayMapping {
    fn into_mapping(self) -> Result<GatewayMapping> {
        let mapping = GatewayMapping {
            gateway: self
                .gateway
                .parse::<Ipv4Addr>()
                .map_err(|_| Error::Invalid("NATIVE_IP"))?,
            mesh: self
                .mesh
                .parse::<SocketAddrV4>()
                .map_err(|_| Error::Invalid("NATIVE_SOCKET"))?,
            protocols: self
                .protocols
                .into_iter()
                .map(|protocol| match protocol {
                    RawMappingProtocol::Pcp => MappingProtocol::Pcp,
                    RawMappingProtocol::NatPmp => MappingProtocol::NatPmp,
                    RawMappingProtocol::Upnp => MappingProtocol::Upnp,
                })
                .collect(),
            upnp_http_ports: self.upnp_http_ports,
        };
        mapping.validate_declaration()?;
        Ok(mapping)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHost {
    name: RawHostName,
    public_key: String,
    network_group: RawGroup,
}
#[derive(Clone, Copy, Deserialize)]
#[serde(try_from = "String")]
enum RawHostName {
    Local,
    Dockers,
    Work,
    Archlinux30,
    Archlinux31,
}
impl TryFrom<String> for RawHostName {
    type Error = &'static str;
    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        match value.as_str() {
            "local" => Ok(Self::Local),
            "dockers" => Ok(Self::Dockers),
            "work" => Ok(Self::Work),
            "archlinux30" => Ok(Self::Archlinux30),
            "archlinux31" => Ok(Self::Archlinux31),
            _ => Err("NATIVE_ENUM_STRING"),
        }
    }
}

impl From<RawHostName> for Host {
    fn from(value: RawHostName) -> Self {
        match value {
            RawHostName::Local => Self::Local,
            RawHostName::Dockers => Self::Dockers,
            RawHostName::Work => Self::Work,
            RawHostName::Archlinux30 => Self::Archlinux30,
            RawHostName::Archlinux31 => Self::Archlinux31,
        }
    }
}
#[derive(Deserialize)]
#[serde(try_from = "String")]
enum RawGroup {
    Local,
    Home,
    Work,
    ArchlinuxLan,
}
impl TryFrom<String> for RawGroup {
    type Error = &'static str;
    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        match value.as_str() {
            "local" => Ok(Self::Local),
            "home" => Ok(Self::Home),
            "work" => Ok(Self::Work),
            "archlinux-lan" => Ok(Self::ArchlinuxLan),
            _ => Err("NATIVE_ENUM_STRING"),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInterface {
    name: String,
    index: u32,
    addresses: Vec<String>,
}
#[derive(Deserialize)]
#[serde(try_from = "String")]
enum RawProtocol {
    Udp,
    Tcp,
}
impl TryFrom<String> for RawProtocol {
    type Error = &'static str;
    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        match value.as_str() {
            "udp" => Ok(Self::Udp),
            "tcp" => Ok(Self::Tcp),
            _ => Err("NATIVE_ENUM_STRING"),
        }
    }
}

impl From<RawProtocol> for Protocol {
    fn from(value: RawProtocol) -> Self {
        match value {
            RawProtocol::Udp => Self::Udp,
            RawProtocol::Tcp => Self::Tcp,
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEndpoint {
    host: RawHostName,
    protocol: RawProtocol,
    address: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawListener {
    protocol: RawProtocol,
    address: String,
    sources: Vec<RawSource>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSource {
    network: String,
    prefix: u8,
}

fn hosts(raw: Vec<RawHost>) -> Result<Vec<HostBinding>> {
    raw.into_iter()
        .map(|h| {
            Ok(HostBinding {
                host: h.name.into(),
                public_key: hex(&h.public_key)?,
                group: match h.network_group {
                    RawGroup::Local => Group::Local,
                    RawGroup::Home => Group::Home,
                    RawGroup::Work => Group::Work,
                    RawGroup::ArchlinuxLan => Group::ArchlinuxLan,
                },
            })
        })
        .collect()
}
impl RawSubject {
    fn into_spec(
        self,
        network_id: NetworkId,
        pins: Pins,
        created_at: u64,
        expires_at: u64,
        hosts: Vec<HostBinding>,
    ) -> Result<Spec> {
        Ok(Spec {
            network_id,
            local_node_id: hex(&self.local_node_id)?,
            pins,
            created_at,
            expires_at,
            hosts,
            interfaces: self
                .interfaces
                .into_iter()
                .map(|i| {
                    Ok(Interface {
                        name: i.name,
                        index: i.index,
                        addresses: i.addresses.iter().map(|s| ip(s)).collect::<Result<_>>()?,
                    })
                })
                .collect::<Result<_>>()?,
            allowed_endpoints: self
                .allowed_endpoints
                .into_iter()
                .map(|e| {
                    Ok(Endpoint {
                        host: e.host.into(),
                        protocol: e.protocol.into(),
                        address: socket(&e.address)?,
                    })
                })
                .collect::<Result<_>>()?,
            listeners: self
                .listeners
                .into_iter()
                .map(|l| {
                    Ok(Listener {
                        protocol: l.protocol.into(),
                        address: socket(&l.address)?,
                        sources: l
                            .sources
                            .into_iter()
                            .map(|s| {
                                Ok(Source {
                                    network: ip(&s.network)?,
                                    prefix: s.prefix,
                                })
                            })
                            .collect::<Result<_>>()?,
                    })
                })
                .collect::<Result<_>>()?,
            limits: Limits {
                max_connections: self.max_connections,
                max_bytes_per_second: self.max_bytes_per_second,
                control_objects_per_second: self.control_objects_per_second,
            },
            cleanup_id: hex(&self.cleanup_id)?,
            public_dht: self.public_dht,
            discovery_peers: self.discovery_peers,
            gateway_mapping: self
                .gateway_mapping
                .map(RawGatewayMapping::into_mapping)
                .transpose()?,
        })
    }
}
impl RawPermit {
    fn into_spec(self) -> Result<Spec> {
        require(
            self.version == 1 && self.purpose == "real_network_test",
            "NATIVE_SCHEMA",
        )?;
        let pins = Pins {
            source: hex(&self.source_manifest_sha256)?,
            review: hex(&self.review_sha256)?,
            authorization: hex(&self.operator_authorization_sha256)?,
        };
        let subject = RawSubject {
            local_node_id: self.local_node_id,
            interfaces: self.interfaces,
            allowed_endpoints: self.allowed_endpoints,
            listeners: self.listeners,
            max_connections: self.max_connections,
            max_bytes_per_second: self.max_bytes_per_second,
            control_objects_per_second: self.control_objects_per_second,
            cleanup_id: self.cleanup_id,
            public_dht: self.public_dht,
            discovery_peers: self.discovery_peers,
            gateway_mapping: self.gateway_mapping,
        };
        subject.into_spec(
            hex(&self.network_id)?,
            pins,
            self.created_at,
            self.expires_at,
            hosts(self.hosts)?,
        )
    }
}

// No caller-controlled expected pins are exposed by the production API.
struct Expected<'a> {
    pins: Pins,
    authorization: &'a str,
}
impl<'a> Expected<'a> {
    fn build() -> Result<Self> {
        Self::from_build_values(
            option_env!("MESH_NATIVE_SOURCE_SHA256"),
            option_env!("MESH_NATIVE_REVIEW_SHA256"),
            option_env!("MESH_NATIVE_AUTHORIZATION_SHA256"),
            option_env!("MESH_NATIVE_AUTHORIZATION_JSON"),
        )
    }
    fn from_build_values(
        source: Option<&str>,
        review: Option<&str>,
        authorization: Option<&str>,
        document: Option<&'a str>,
    ) -> Result<Self> {
        let missing = || Error::Invalid("NATIVE_BUILD_PINS");
        let pins = Pins {
            source: hex(source.ok_or_else(missing)?)?,
            review: hex(review.ok_or_else(missing)?)?,
            authorization: hex(authorization.ok_or_else(missing)?)?,
        };
        let document = document.ok_or_else(missing)?;
        require(document.len() <= MAX_JSON, "NATIVE_JSON_SIZE")?;
        require(
            Sha256::digest(document.as_bytes())[..] == pins.authorization,
            "NATIVE_AUTHORIZATION_HASH",
        )?;
        Ok(Self {
            pins,
            authorization: document,
        })
    }
    fn authority(&self, actual_network: NetworkId, actual_local: NodeId) -> Result<Spec> {
        let raw: RawAuthorization = parse(self.authorization.as_bytes())?;
        require(
            raw.version == 1 && raw.purpose == "real_network_test_authorization",
            "NATIVE_AUTHORIZATION_SCHEMA",
        )?;
        let network = hex(&raw.network_id)?;
        require(
            network == actual_network
                && hex::<32>(&raw.source_manifest_sha256)? == self.pins.source,
            "NATIVE_AUTHORIZATION_BINDING",
        )?;
        require(
            (1..=4).contains(&raw.subjects.len()),
            "NATIVE_SUBJECT_COUNT",
        )?;
        let hosts = hosts(raw.hosts)?;
        let mut ids = BTreeSet::new();
        let mut selected = None;
        for subject in raw.subjects {
            let spec = subject.into_spec(
                network,
                self.pins.clone(),
                raw.created_at,
                raw.expires_at,
                hosts.clone(),
            )?;
            require(ids.insert(spec.local_node_id), "NATIVE_SUBJECT_DUPLICATE")?;
            // Validate all subjects, not just the one selected for this process.
            NativePermit::authorize(spec.clone(), &spec)?;
            if spec.local_node_id == actual_local {
                selected = Some(spec);
            }
        }
        selected.ok_or(Error::Invalid("NATIVE_SUBJECT_MISSING"))
    }
}

#[cfg(feature = "isolated-kernel-fixture")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFixtureAuthorization {
    version: u8,
    purpose: String,
    source_manifest_sha256: String,
    created_at: u64,
    expires_at: u64,
    cleanup_id: String,
    #[serde(default)]
    public_dht: bool,
    #[serde(default)]
    discovery_peers: bool,
    #[serde(default)]
    gateway_mapping: Option<RawGatewayMapping>,
    /// Build-level isolated DHT role and allowlist. Absent or empty leaves the role disabled.
    #[serde(default)]
    isolated_dht: Vec<SocketAddrV4>,
}

#[cfg(feature = "isolated-kernel-fixture")]
pub(crate) struct FixtureAuthorization {
    pub(crate) pins: Pins,
    pub(crate) created_at: u64,
    pub(crate) expires_at: u64,
    pub(crate) cleanup_id: [u8; 16],
    pub(crate) public_dht: bool,
    pub(crate) discovery_peers: bool,
    pub(crate) gateway_mapping: Option<GatewayMapping>,
    pub(crate) isolated_dht: Vec<SocketAddrV4>,
}

#[cfg(feature = "isolated-kernel-fixture")]
fn strict_fixture_mapping(
    mapping: &GatewayMapping,
    public_dht: bool,
    _discovery_peers: bool,
) -> Result<()> {
    // The dynamic-peer role is authorized next to a mapping on purpose: the fixture relays a dial
    // to the mapped tuple, so the publisher has to admit an address the mapping itself produced.
    // Everything else about a mapping fixture stays fixed.
    mapping.validate_declaration()?;
    require(
        !public_dht
            && mapping.gateway == Ipv4Addr::new(11, 0, 0, 3)
            && mapping.mesh == SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 1), 47817)
            // The fixture may declare the IGD HTTP ports it actually serves, but only the fixed
            // range on the fixture gateway; anything else stays refused.
            && mapping
                .upnp_http_ports
                .iter()
                .all(|port| FIXTURE_UPNP_PORTS.contains(port))
            && mapping
                .upnp_http_ports
                .iter()
                .enumerate()
                .all(|(index, port)| !mapping.upnp_http_ports[..index].contains(port))
            && mapping.protocols.iter().all(|p| {
                matches!(
                    p,
                    MappingProtocol::Pcp | MappingProtocol::NatPmp | MappingProtocol::Upnp
                )
            }),
        "FIXTURE_MAPPING_DENIED",
    )
}

#[cfg(feature = "isolated-kernel-fixture")]
fn fixture_authority(expected: Expected<'_>, wall: u64) -> Result<FixtureAuthorization> {
    let raw: RawFixtureAuthorization = parse(expected.authorization.as_bytes())?;
    require(
        raw.version == 1 && raw.purpose == "isolated_kernel_fixture_authorization",
        "FIXTURE_AUTHORIZATION_SCHEMA",
    )?;
    require(
        hex::<32>(&raw.source_manifest_sha256)? == expected.pins.source,
        "FIXTURE_AUTHORIZATION_SOURCE",
    )?;
    require(
        raw.expires_at > raw.created_at
            && raw.expires_at - raw.created_at <= 90
            && wall >= raw.created_at
            && wall < raw.expires_at,
        "FIXTURE_AUTHORIZATION_WINDOW",
    )?;
    let gateway_mapping = raw
        .gateway_mapping
        .map(RawGatewayMapping::into_mapping)
        .transpose()?;
    if let Some(mapping) = &gateway_mapping {
        // The grant hands out roles, not one node's shape: it may pair a gateway mapping with the
        // dynamic-peer role so a fixture can run a publisher and a dialer. No single node spec may
        // hold both, and that rule stays in `strict_fixture_mapping` for every spec that maps.
        // One gate, one place: the spec-level rule below already fixes the gateway, the mesh
        // tuple, the protocol set and the IGD ports, so this level can never drift from it.
        strict_fixture_mapping(mapping, raw.public_dht, raw.discovery_peers)?;
    }
    require(
        !(raw.public_dht && !raw.isolated_dht.is_empty())
            && raw.isolated_dht.len() <= 3
            && raw.isolated_dht.iter().all(|address| {
                matches!(address.ip().octets(), [11, 0, 0, 1..=3])
                    && (6881..=6883).contains(&address.port())
            }),
        "FIXTURE_ISOLATED_DHT_DENIED",
    )?;
    let mut unique = BTreeSet::new();
    require(
        raw.isolated_dht
            .iter()
            .all(|address| unique.insert(*address)),
        "FIXTURE_ISOLATED_DHT_DENIED",
    )?;
    Ok(FixtureAuthorization {
        pins: expected.pins,
        created_at: raw.created_at,
        expires_at: raw.expires_at,
        cleanup_id: hex(&raw.cleanup_id)?,
        public_dht: raw.public_dht,
        discovery_peers: raw.discovery_peers,
        gateway_mapping,
        isolated_dht: raw.isolated_dht,
    })
}

/// Fixed build values only; no caller-supplied expected pins or authorization document.
#[cfg(feature = "isolated-kernel-fixture")]
pub(crate) fn fixture_build_authority() -> Result<FixtureAuthorization> {
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::Invalid("FIXTURE_CLOCK"))?
        .as_secs();
    fixture_authority(Expected::build()?, wall)
}

#[cfg(feature = "isolated-kernel-fixture")]
fn check_fixture_discovery_authority(
    spec: &Spec,
    authority: &Spec,
    build: &FixtureAuthorization,
) -> Result<()> {
    for candidate in [spec, authority] {
        if let Some(mapping) = &candidate.gateway_mapping {
            strict_fixture_mapping(mapping, candidate.public_dht, candidate.discovery_peers)?;
            require(
                build
                    .gateway_mapping
                    .as_ref()
                    .is_some_and(|parent| mapping.is_subset_of(parent)),
                "NATIVE_FIXTURE_AUTHORITY_DENIED",
            )?;
        }
        require(
            candidate.pins == build.pins
                && candidate.cleanup_id == build.cleanup_id
                && candidate.created_at >= build.created_at
                && candidate.expires_at <= build.expires_at
                && candidate
                    .expires_at
                    .checked_sub(candidate.created_at)
                    .is_some_and(|window| (1..=90).contains(&window))
                && (!candidate.public_dht || build.public_dht)
                && (!candidate.discovery_peers || build.discovery_peers),
            "NATIVE_FIXTURE_AUTHORITY_DENIED",
        )?;
    }
    require(
        spec.created_at >= authority.created_at
            && spec.expires_at <= authority.expires_at
            && (!spec.public_dht || authority.public_dht)
            && (!spec.discovery_peers || authority.discovery_peers)
            && match (&spec.gateway_mapping, &authority.gateway_mapping) {
                (None, _) => true,
                (Some(child), Some(parent)) => child.is_subset_of(parent),
                (Some(_), None) => false,
            },
        "NATIVE_FIXTURE_AUTHORITY_DENIED",
    )
}

#[cfg(feature = "isolated-kernel-fixture")]
fn fixture_mapping_ready(
    spec: &Spec,
    authority: &Spec,
    build: &FixtureAuthorization,
) -> Result<()> {
    check_fixture_discovery_authority(spec, authority, build)?;
    for candidate in [spec, authority] {
        if let Some(mapping) = &candidate.gateway_mapping {
            require(
                mapping.protocols.iter().all(|p| {
                    matches!(
                        p,
                        MappingProtocol::Pcp | MappingProtocol::NatPmp | MappingProtocol::Upnp
                    )
                }) && mapping
                    .upnp_http_ports
                    .iter()
                    .all(|port| FIXTURE_UPNP_PORTS.contains(port)),
                "NATIVE_FIXTURE_MAPPING_NOT_READY",
            )?;
        }
    }
    Ok(())
}

fn check_file_metadata(metadata: &std::fs::Metadata, euid: u32) -> Result<()> {
    require(
        metadata.is_file() && metadata.uid() == euid && metadata.mode() & 0o7777 == 0o600,
        "NATIVE_FILE_PROTECTION",
    )?;
    require(metadata.len() <= MAX_JSON as u64, "NATIVE_JSON_SIZE")
}
fn read_protected(path: &Path) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Error::Invalid("NATIVE_FILE_OPEN"))?;
    let metadata = file
        .metadata()
        .map_err(|_| Error::Invalid("NATIVE_FILE_METADATA"))?;
    // SAFETY: geteuid has no pointer arguments and does not modify process state.
    let euid = unsafe { libc::geteuid() };
    check_file_metadata(&metadata, euid)?;
    let mut bytes = Vec::new();
    file.take((MAX_JSON + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Invalid("NATIVE_FILE_READ"))?;
    require(bytes.len() <= MAX_JSON, "NATIVE_JSON_SIZE")?;
    Ok(bytes)
}

struct Observed {
    name: String,
    index: u32,
    addresses: BTreeSet<IpAddr>,
    physical: bool,
}
/// One interface as the kernel reports it; `physical` is the production device-symlink fact and
/// `loopback` the real `IFF_LOOPBACK` flag, so neither can be claimed by a JSON label.
struct Kernel {
    index: u32,
    addresses: BTreeSet<IpAddr>,
    physical: bool,
    #[cfg(feature = "isolated-kernel-fixture")]
    ipv6_complete: bool,
    #[cfg(feature = "isolated-kernel-fixture")]
    loopback: bool,
}
/// One code per OS fact, so a refusal names the predicate that failed instead of collapsing a
/// device-class mismatch and a missing address into the same `NATIVE_OS_INTERFACE` verdict.
fn check_observed(interface: &Interface, observed: &Observed) -> Result<()> {
    require(interface.name == observed.name, "NATIVE_OS_NAME")?;
    require(interface.index == observed.index, "NATIVE_OS_INDEX")?;
    // The device class is the whole point: a virtual link is never physical, whatever the permit
    // says about its addresses.
    require(observed.physical, "NATIVE_OS_PHYSICAL")?;
    require(
        interface
            .addresses
            .iter()
            .all(|address| observed.addresses.contains(address)),
        "NATIVE_OS_ADDRESS",
    )
}
#[cfg(test)]
#[allow(dead_code)]
fn kernel_reference(interface: &Interface) -> Result<Kernel> {
    // The name is already core-validated; the stricter path rule also excludes dot components.
    require(
        !interface.name.is_empty()
            && interface.name != "."
            && interface.name != ".."
            && interface.name.len() <= 15
            && interface
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b)),
        "NATIVE_OS_NAME",
    )?;
    let name =
        CString::new(interface.name.as_str()).map_err(|_| Error::Invalid("NATIVE_OS_NAME"))?;
    // SAFETY: name is NUL-terminated and remains alive for the call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    require(index != 0 && index == interface.index, "NATIVE_OS_INDEX")?;
    let mut head = std::ptr::null_mut();
    // SAFETY: head is writable; on success the list is owned until freeifaddrs below.
    require(
        unsafe { libc::getifaddrs(&mut head) } == 0,
        "NATIVE_OS_ADDRESSES",
    )?;
    struct Addresses(*mut libc::ifaddrs);
    impl Drop for Addresses {
        fn drop(&mut self) {
            // SAFETY: this is the original successful getifaddrs allocation, freed once.
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
    let _allocation = Addresses(head);
    let mut cursor = head;
    let mut addresses = BTreeSet::new();
    let mut physical_flags = true;
    #[cfg(feature = "isolated-kernel-fixture")]
    let mut loopback = false;
    while !cursor.is_null() {
        // SAFETY: all nodes, names and sockaddr pointers belong to the live getifaddrs list;
        // family is checked before casting and no pointer escapes this loop.
        unsafe {
            let entry = &*cursor;
            if !entry.ifa_name.is_null() && CStr::from_ptr(entry.ifa_name) == name.as_c_str() {
                physical_flags &=
                    entry.ifa_flags & (libc::IFF_LOOPBACK | libc::IFF_POINTOPOINT) as u32 == 0;
                #[cfg(feature = "isolated-kernel-fixture")]
                {
                    loopback |= entry.ifa_flags & libc::IFF_LOOPBACK as u32 != 0;
                }
                if !entry.ifa_addr.is_null() {
                    match i32::from((*entry.ifa_addr).sa_family) {
                        libc::AF_INET => {
                            let addr = &*entry.ifa_addr.cast::<libc::sockaddr_in>();
                            addresses.insert(IpAddr::V4(Ipv4Addr::from(
                                addr.sin_addr.s_addr.to_ne_bytes(),
                            )));
                        }
                        libc::AF_INET6 => {
                            let addr = &*entry.ifa_addr.cast::<libc::sockaddr_in6>();
                            addresses.insert(IpAddr::V6(Ipv6Addr::from(addr.sin6_addr.s6_addr)));
                        }
                        _ => {}
                    }
                }
            }
            cursor = entry.ifa_next;
        }
    }
    // Point lookup only: a kernel device symlink is required, not a JSON physical label.
    let physical = physical_flags
        && Path::new("/sys/class/net")
            .join(&interface.name)
            .join("device")
            .try_exists()
            .map_err(|_| Error::Invalid("NATIVE_OS_DEVICE"))?;
    Ok(Kernel {
        index,
        addresses,
        physical,
        #[cfg(feature = "isolated-kernel-fixture")]
        ipv6_complete: true,
        #[cfg(feature = "isolated-kernel-fixture")]
        loopback,
    })
}
fn observe(interface: &Interface) -> Result<Observed> {
    #[cfg(test)]
    if interface.name == "unit-native" && tests::SYNTHETIC_OS.get() {
        return Ok(Observed {
            name: interface.name.clone(),
            index: interface.index,
            addresses: interface.addresses.iter().copied().collect(),
            physical: true,
        });
    }
    // The production policy rejects loopback by name before any OS fact is read.
    require(interface.name != "lo", "NATIVE_OS_NAME")?;
    let actual = kernel(interface)?;
    Ok(Observed {
        name: interface.name.clone(),
        index: actual.index,
        addresses: actual.addresses,
        physical: actual.physical,
    })
}

/// Opaque fixed-build host authorization, not constructible from pure core facts.
///
/// ```compile_fail
/// fn forge(native: mesh_core::native::NativePermit) -> mesh_lab::permit::HostPermit {
///     native.into()
/// }
/// ```
/// ```compile_fail
/// fn forge(native: mesh_core::native::NativePermit) -> mesh_lab::permit::HostPermit {
///     mesh_lab::permit::HostPermit { native }
/// }
/// ```
#[derive(Clone)]
pub struct HostPermit {
    native: NativePermit,
}
impl HostPermit {
    /// Revalidates the shared lease and the declared topology as the kernel reports it now.
    pub fn check(&self) -> Result<()> {
        let result = (|| {
            self.native.check()?;
            self.check_topology()
        })();
        if result.is_err() {
            self.native.close();
        }
        result
    }
    /// Verify only that this socket belongs to the current network namespace.
    /// This grants no source, listener, device, or I/O authority.
    pub fn check_socket_namespace(&self, socket: &std::net::UdpSocket) -> Result<()> {
        self.check()?;
        let result = discovery::check_socket_namespace(socket);
        if result.is_err() {
            self.close();
        }
        result
    }
    fn check_topology(&self) -> Result<()> {
        #[cfg(feature = "isolated-kernel-fixture")]
        {
            if let Some(fixture) = self.native.fixture() {
                return isolated::check(&self.native, &fixture);
            }
        }
        for interface in self.native.interfaces() {
            check_observed(interface, &observe(interface)?)?;
        }
        Ok(())
    }
    /// Test-only isolated-loopback admission for one unshared user/net namespace pair.
    ///
    /// `host_userns_inode` and `host_netns_inode` are the pre-unshare facts measured by the
    /// coordinator; the single UID mapping is read from this process's own `/proc/self/uid_map`,
    /// so no caller can supply a map of its own. Nothing here relaxes `load`.
    // The joint harness that consumes this constructor lands later; only this module's own
    // negative test calls it today.
    #[allow(dead_code)]
    #[cfg(feature = "isolated-kernel-fixture")]
    pub(crate) fn isolated_fixture(
        spec: Spec,
        authority: &Spec,
        host_userns_inode: u64,
        host_netns_inode: u64,
    ) -> Result<Self> {
        let declares_isolated_dht = [&spec, authority].iter().any(|candidate| {
            candidate.allowed_endpoints.iter().any(|endpoint| {
                endpoint.protocol == mesh_core::native::Protocol::Udp
                    && match endpoint.address {
                        std::net::SocketAddr::V4(address) => {
                            matches!(address.ip().octets(), [11, 0, 0, 1..=3])
                                && (6881..=6883).contains(&address.port())
                        }
                        std::net::SocketAddr::V6(_) => false,
                    }
            })
        });
        let mut isolated_dht = Vec::new();
        let fixture = if spec.public_dht
            || spec.discovery_peers
            || authority.public_dht
            || authority.discovery_peers
            || spec.gateway_mapping.is_some()
            || authority.gateway_mapping.is_some()
            || declares_isolated_dht
        {
            let build = fixture_build_authority()?;
            fixture_mapping_ready(&spec, authority, &build)?;
            isolated_dht = build.isolated_dht.clone();
            let fixture = isolated::facts(host_userns_inode, host_netns_inode)?;
            discovery::routes::check()?;
            fixture
        } else {
            isolated::facts(host_userns_inode, host_netns_inode)?
        };
        let permit = Self {
            native: NativePermit::authorize_isolated_dht_fixture(
                spec,
                authority,
                fixture,
                isolated_dht,
            )?,
        };
        permit.check()?;
        Ok(permit)
    }
    pub fn network_id(&self) -> NetworkId {
        self.core().network_id()
    }
    pub fn local_node_id(&self) -> NodeId {
        self.core().local_node_id()
    }
    pub fn close(&self) {
        self.native.close();
    }
    pub(crate) fn shares_state(&self, other: &Self) -> bool {
        self.native.shares_state(&other.native)
    }
    #[cfg(all(
        feature = "isolated-kernel-fixture",
        feature = "connectivity-mapping",
        target_os = "linux"
    ))]
    pub(crate) fn check_mapping_fixture(&self, socket: &std::net::UdpSocket) -> Result<()> {
        let mesh = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 1), 47817);
        if self.native.fixture().is_none() || self.native.mapping_for_mesh(mesh).is_err() {
            return Err(Error::Invalid("PORT_MAPPING_NATIVE_UNSUPPORTED"));
        }
        self.check_socket_namespace(socket)?;
        require(
            crate::native::check_udp_socket(self, socket)? == SocketAddr::V4(mesh),
            "NATIVE_MAPPING_MESH_CHANGED",
        )?;
        self.native.mapping_for_mesh(mesh)?;
        Ok(())
    }
    /// Only trusted in-crate consumers may borrow the shared metadata/budget capability.
    pub(crate) fn core(&self) -> &NativePermit {
        &self.native
    }
}

/// Load a protected local permit using only fixed build authorization and live OS facts.
pub fn load(path: &Path, actual_network: NetworkId, actual_local: NodeId) -> Result<HostPermit> {
    let expected = Expected::build()?;
    let authority = expected.authority(actual_network, actual_local)?;
    let spec = parse::<RawPermit>(&read_protected(path)?)?.into_spec()?;
    let permit = HostPermit {
        native: NativePermit::authorize(spec, &authority)?,
    };
    permit.check()?;
    Ok(permit)
}

/// Test-only facts of the isolated fixture namespace; no production path reaches this module.
#[cfg(feature = "isolated-kernel-fixture")]
mod isolated {
    use super::*;
    use mesh_core::native::Fixture;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::MetadataExt;

    const NSFS_MAGIC: u64 = 0x6e73_6673;
    // Linux UAPI linux/nsfs.h: _IO(0xb7, 1), not _IOR.
    const NS_GET_USERNS: libc::c_ulong = 0xb701;
    const ZERO_CAPS: &str = "0000000000000000";
    const CAP_KEYS: [&str; 5] = ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"];

    fn invalid(code: &'static str) -> Error {
        Error::Invalid(code)
    }
    fn read(path: &str, code: &'static str) -> Result<String> {
        let mut text = String::new();
        let mut file = std::fs::File::open(path).map_err(|_| invalid(code))?;
        std::io::Read::read_to_string(&mut file, &mut text).map_err(|_| invalid(code))?;
        Ok(text)
    }
    fn namespace(file: &std::fs::File, code: &'static str) -> Result<u64> {
        let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: a live fd and correctly sized writable statfs output, initialized on success.
        require(
            unsafe { libc::fstatfs(file.as_raw_fd(), info.as_mut_ptr()) } == 0,
            code,
        )?;
        let info = unsafe { info.assume_init() };
        let metadata = file.metadata().map_err(|_| invalid(code))?;
        require(
            info.f_type as u64 == NSFS_MAGIC && metadata.ino() != 0,
            code,
        )?;
        Ok(metadata.ino())
    }
    fn inode(name: &str) -> Result<u64> {
        let file = std::fs::File::open(format!("/proc/thread-self/ns/{name}"))
            .map_err(|_| invalid("NATIVE_FIXTURE_NAMESPACE"))?;
        namespace(&file, "NATIVE_FIXTURE_NAMESPACE")
    }
    /// Owning user namespace of the current net namespace, resolved by the kernel.
    fn owner_userns() -> Result<u64> {
        let file = std::fs::File::open("/proc/thread-self/ns/net")
            .map_err(|_| invalid("NATIVE_FIXTURE_OWNER"))?;
        // SAFETY: the descriptor is a live netns reference; NS_GET_USERNS returns a new owned fd
        // or -1 and takes no pointer arguments.
        let owned = unsafe { libc::ioctl(file.as_raw_fd(), NS_GET_USERNS) };
        require(owned >= 0, "NATIVE_FIXTURE_OWNER")?;
        // SAFETY: a non-negative ioctl result is a freshly created descriptor owned by this scope.
        let owner = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(owned) });
        namespace(&owner, "NATIVE_FIXTURE_OWNER")
    }
    /// Exactly one identity mapping `0 <host_uid> 1`; the initial `0 0 4294967295` map fails.
    /// The mapped host uid is a kernel fact, so no caller can pass a map of its own.
    fn uid_map() -> Result<u32> {
        let map = read("/proc/thread-self/uid_map", "NATIVE_FIXTURE_UIDMAP")?;
        let mut lines = map.lines().filter(|line| !line.trim().is_empty());
        let line = lines.next().ok_or(invalid("NATIVE_FIXTURE_UIDMAP"))?;
        let fields: Vec<&str> = line.split_whitespace().collect();
        let host = fields
            .get(1)
            .and_then(|value| value.parse::<u32>().ok())
            .ok_or(invalid("NATIVE_FIXTURE_UIDMAP"))?;
        require(
            lines.next().is_none()
                && fields.len() == 3
                && fields[0] == "0"
                && fields[2] == "1"
                && host != 0,
            "NATIVE_FIXTURE_UIDMAP",
        )?;
        Ok(host)
    }
    /// The Actor keeps no capability in any of the five sets and must not regain privileges.
    fn unprivileged() -> Result<()> {
        let status = read("/proc/thread-self/status", "NATIVE_FIXTURE_ACTOR")?;
        for key in CAP_KEYS {
            let line = status
                .lines()
                .find(|line| line.starts_with(key))
                .ok_or(invalid("NATIVE_FIXTURE_ACTOR"))?;
            require(
                line[key.len()..].trim() == ZERO_CAPS,
                "NATIVE_FIXTURE_ACTOR",
            )?;
        }
        // SAFETY: PR_GET_NO_NEW_PRIVS takes no pointer arguments and does not modify state.
        require(
            unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } == 1,
            "NATIVE_FIXTURE_ACTOR",
        )?;
        // SAFETY: geteuid has no arguments and does not modify process state.
        require(unsafe { libc::geteuid() } == 0, "NATIVE_FIXTURE_ACTOR")
    }
    fn allowed_address(ip: IpAddr, discovery: bool, mapping: bool) -> bool {
        ip == IpAddr::V4(Ipv4Addr::LOCALHOST)
            || ip == IpAddr::V6(Ipv6Addr::LOCALHOST)
            || ((discovery || mapping)
                && matches!(ip, IpAddr::V4(v) if matches!(v.octets(), [11, 0, 0, 1..=3])))
            || (discovery && ip == IpAddr::V4(Ipv4Addr::new(10, 231, 0, 2)))
    }
    /// Only `lo` as the kernel reports it; the loopback flag and addresses are real facts.
    fn check_interface(declared: &Interface, discovery: bool, mapping: bool) -> Result<()> {
        require(declared.name == "lo", "NATIVE_FIXTURE_INTERFACE")?;
        let actual = kernel(declared)?;
        check_interface_facts(declared, &actual, discovery, mapping)
    }
    fn check_interface_facts(
        declared: &Interface,
        actual: &Kernel,
        discovery: bool,
        mapping: bool,
    ) -> Result<()> {
        require(
            actual.ipv6_complete
                && actual.loopback
                && actual
                    .addresses
                    .iter()
                    .all(|ip| allowed_address(*ip, discovery, mapping))
                && actual.index == declared.index
                && declared
                    .addresses
                    .iter()
                    .all(|address| actual.addresses.contains(address)),
            "NATIVE_FIXTURE_INTERFACE",
        )
    }
    fn only_loopback() -> Result<()> {
        // SAFETY: if_nameindex returns a terminated owned interface-name table for this thread's netns.
        let names = unsafe { libc::if_nameindex() };
        require(!names.is_null(), "NATIVE_FIXTURE_INTERFACE_SET")?;
        struct Names(*mut libc::if_nameindex);
        impl Drop for Names {
            fn drop(&mut self) {
                // SAFETY: one successful if_nameindex allocation, freed exactly once.
                unsafe { libc::if_freenameindex(self.0) };
            }
        }
        let _names = Names(names);
        // SAFETY: the first entry exists; require it is a real interface before reading the sentinel.
        let first = unsafe { &*names };
        require(
            first.if_index != 0 && !first.if_name.is_null(),
            "NATIVE_FIXTURE_INTERFACE_SET",
        )?;
        // SAFETY: the kernel returns a NUL-terminated name and a sentinel after the first entry.
        require(
            unsafe { CStr::from_ptr(first.if_name) } == c"lo"
                && unsafe { (*names.add(1)).if_index } == 0,
            "NATIVE_FIXTURE_INTERFACE_SET",
        )
    }
    pub(super) fn facts(host_userns: u64, host_netns: u64) -> Result<Fixture> {
        let userns = inode("user")?;
        let netns = inode("net")?;
        require(
            host_userns != 0
                && host_netns != 0
                && userns != host_userns
                && netns != host_netns
                && owner_userns()? == userns,
            "NATIVE_FIXTURE_NAMESPACE",
        )?;
        let host_uid = uid_map()?;
        unprivileged()?;
        only_loopback()?;
        Ok(Fixture {
            host_uid,
            userns,
            netns,
            host_userns,
            host_netns,
        })
    }
    pub(super) fn check(native: &NativePermit, fixture: &Fixture) -> Result<()> {
        // Every check re-reads the same facts, so a later namespace, mapping or capability change
        // rejects instead of trusting the constructor-time snapshot.
        require(
            facts(fixture.host_userns, fixture.host_netns)? == *fixture,
            "NATIVE_FIXTURE_NAMESPACE",
        )?;
        let discovery =
            native.public_dht() || native.discovery_peers() || native.isolated_dht_role();
        let mesh = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 1), 47817);
        let mapping = native.mapping_for_mesh(mesh).is_ok();
        for declared in native.interfaces() {
            check_interface(declared, discovery, mapping)?;
        }
        if discovery || mapping {
            super::discovery::routes::check()?;
        }
        Ok(())
    }
    #[cfg(test)]
    #[test]
    fn incomplete_ipv6_cannot_hide_an_unapproved_fixture_address() {
        let declared = Interface {
            name: "lo".into(),
            index: 1,
            addresses: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        };
        let mut actual = Kernel {
            index: 1,
            addresses: declared.addresses.iter().copied().collect(),
            physical: false,
            ipv6_complete: true,
            loopback: true,
        };
        assert!(check_interface_facts(&declared, &actual, false, false).is_ok());
        actual.addresses.insert("::2".parse().unwrap());
        assert!(check_interface_facts(&declared, &actual, false, false).is_err());
        actual.addresses.remove(&"::2".parse::<IpAddr>().unwrap());
        actual.ipv6_complete = false;
        assert!(check_interface_facts(&declared, &actual, false, false).is_err());
    }

    #[test]
    fn observed_fixture_addresses_are_role_specific() {
        for (value, plain, mapping, discovery) in [
            ("127.0.0.1", true, true, true),
            ("::1", true, true, true),
            ("11.0.0.1", false, true, true),
            ("11.0.0.2", false, true, true),
            ("11.0.0.3", false, true, true),
            ("10.231.0.2", false, false, true),
            ("127.0.0.2", false, false, false),
            ("11.0.0.4", false, false, false),
            ("10.231.0.3", false, false, false),
            ("8.8.8.8", false, false, false),
            ("::2", false, false, false),
        ] {
            let ip = value.parse().unwrap();
            assert_eq!(allowed_address(ip, false, false), plain);
            assert_eq!(allowed_address(ip, false, true), mapping);
            assert_eq!(allowed_address(ip, true, false), discovery);
        }
    }
    #[cfg(test)]
    #[test]
    fn security_proc_paths_follow_the_executing_thread() {
        std::thread::spawn(|| {
            // SAFETY: identity queries have no pointer arguments or side effects.
            let tid = unsafe { libc::syscall(libc::SYS_gettid) };
            let stat = read("/proc/thread-self/stat", "NATIVE_FIXTURE_ACTOR").unwrap();
            assert_eq!(
                stat.split_whitespace()
                    .next()
                    .unwrap()
                    .parse::<libc::c_long>()
                    .unwrap(),
                tid
            );
            assert_ne!(tid, unsafe { libc::getpid() } as libc::c_long);
        })
        .join()
        .unwrap();
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::{Value, json};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    thread_local! {
        pub(super) static SYNTHETIC_OS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    // Synthetic OS facts only; the loopback FD never matches this permit's physical tuple.
    pub(crate) fn with_synthetic_native<T>(
        node: &mut crate::Node,
        peers: &[[u8; 32]],
        operation: impl FnOnce(&mut crate::Node) -> T,
    ) -> T {
        with_synthetic_native_spec(node, peers, |_| {}, operation)
    }

    pub(crate) fn with_synthetic_native_spec<T>(
        node: &mut crate::Node,
        peers: &[[u8; 32]],
        configure: impl FnOnce(&mut Spec),
        operation: impl FnOnce(&mut crate::Node) -> T,
    ) -> T {
        let (value, _, _) = fixture();
        let mut spec = spec(&value).unwrap();
        spec.network_id = node.trust.network;
        spec.local_node_id = node.id();
        spec.interfaces[0].name = "unit-native".into();
        let names = [
            Host::Local,
            Host::Work,
            Host::Archlinux30,
            Host::Archlinux31,
        ];
        let publics: Vec<_> = std::iter::once(node.identity.public())
            .chain(peers.iter().copied())
            .collect();
        assert!(publics.len() <= names.len());
        spec.hosts = publics
            .into_iter()
            .zip(names)
            .map(|(public_key, host)| HostBinding {
                host,
                public_key,
                group: match host {
                    Host::Local => Group::Local,
                    Host::Work => Group::Work,
                    _ => Group::ArchlinuxLan,
                },
            })
            .collect();
        spec.allowed_endpoints = spec
            .hosts
            .iter()
            .enumerate()
            .map(|(index, host)| Endpoint {
                host: host.host,
                protocol: Protocol::Udp,
                address: format!("192.0.2.{}:49000", index + 2).parse().unwrap(),
            })
            .collect();
        configure(&mut spec);
        let native = NativePermit::authorize(spec.clone(), &spec).unwrap();
        assert!(node.native.is_none());
        node.native = Some(HostPermit { native });
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                SYNTHETIC_OS.set(false);
            }
        }
        SYNTHETIC_OS.with(|active| assert!(!active.replace(true)));
        let _reset = Reset;
        assert!(node.native.as_ref().unwrap().check().is_ok());
        operation(node)
    }

    pub(crate) fn assert_closed(node: &mut crate::Node, bound: SocketAddr, sent: (u64, u64)) {
        assert!(node.native.as_ref().unwrap().core().check().is_err());
        assert_eq!(node.native_depth, 0);
        assert!(node.sockets.is_empty() && node.tcp.is_empty());
        assert!(node.enrollment.is_none() && node.service_plane.is_none());
        assert!(node.pending.is_empty() && node.responses.is_empty());
        assert!(node.neighbors.is_empty() && node.routes.is_empty());
        assert!(node.handshakes.is_empty() && node.sessions.is_empty() && node.inbox.is_empty());
        assert_eq!(
            (node.stats.udp_sent_frames, node.stats.tcp_sent_frames),
            sent
        );
        let _released_fd = std::net::UdpSocket::bind(bound).unwrap();
        assert!(node.poll(1000, 0).is_err());
        assert!(node.native.is_some() && node.enrollment.is_none() && node.pending.is_empty());
    }

    pub(super) fn encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
    pub(super) fn fixture() -> (Value, Value, NodeId) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let local = mesh_core::identity::node_id(&[7; 32]);
        let subject = json!({
            "local_node_id": encode(&local),
            "interfaces": [{"name":"eth0", "index":2, "addresses":["192.0.2.1"]}],
            "allowed_endpoints": [{"host":"local", "protocol":"udp", "address":"192.0.2.2:49000"}],
            "listeners": [{"protocol":"udp", "address":"192.0.2.1:49001",
                "sources":[{"network":"192.0.2.0", "prefix":24}]}],
            "max_connections":2, "max_bytes_per_second":1024, "control_objects_per_second":2,
            "cleanup_id":"12121212121212121212121212121212"
        });
        let hosts =
            json!([{"name":"local", "public_key":encode(&[7;32]), "network_group":"local"}]);
        let authorization = json!({"version":1, "purpose":"real_network_test_authorization",
            "source_manifest_sha256":encode(&[1;32]), "network_id":encode(&[4;32]),
            "created_at":now-1, "expires_at":now+300, "hosts":hosts, "subjects":[subject.clone()]});
        let mut permit = subject;
        let object = permit.as_object_mut().unwrap();
        object.insert("version".into(), json!(1));
        object.insert("purpose".into(), json!("real_network_test"));
        object.insert("network_id".into(), json!(encode(&[4; 32])));
        object.insert("source_manifest_sha256".into(), json!(encode(&[1; 32])));
        object.insert("review_sha256".into(), json!(encode(&[2; 32])));
        object.insert(
            "operator_authorization_sha256".into(),
            json!(encode(&Sha256::digest(
                authorization.to_string().as_bytes()
            ))),
        );
        object.insert("created_at".into(), json!(now - 1));
        object.insert("expires_at".into(), json!(now + 300));
        object.insert("hosts".into(), hosts);
        (permit, authorization, local)
    }
    pub(super) fn expected(document: &str) -> Expected<'_> {
        Expected::from_build_values(
            Some(&encode(&[1; 32])),
            Some(&encode(&[2; 32])),
            Some(&encode(&Sha256::digest(document.as_bytes()))),
            Some(document),
        )
        .unwrap()
    }
    pub(super) fn spec(value: &Value) -> Result<Spec> {
        parse::<RawPermit>(value.to_string().as_bytes())?.into_spec()
    }
    fn mint(value: &Value, authority: &Spec) -> Result<NativePermit> {
        NativePermit::authorize(spec(value)?, authority)
    }
    #[test]
    fn dockers_home_documents_load_and_enforce_scope() {
        let (mut permit, mut auth, local) = fixture();
        permit["hosts"] = json!([
            {"name":"dockers", "public_key":encode(&[7; 32]), "network_group":"home"},
            {"name":"work", "public_key":encode(&[8; 32]), "network_group":"work"},
            {"name":"archlinux30", "public_key":encode(&[9; 32]), "network_group":"archlinux-lan"}
        ]);
        permit["interfaces"] = json!([{"name":"ens18", "index":2, "addresses":["192.168.2.5"]}]);
        permit["allowed_endpoints"] = json!([
            {"host":"dockers", "protocol":"udp", "address":"192.168.2.5:48100"},
            {"host":"archlinux30", "protocol":"udp", "address":"219.218.158.30:48101"}
        ]);
        permit["listeners"] = json!([{"protocol":"udp", "address":"192.168.2.5:48100",
            "sources":[{"network":"0.0.0.0", "prefix":0}]}]);
        permit["gateway_mapping"] = json!({"gateway":"192.168.2.1", "mesh":"192.168.2.5:48100",
            "protocols":["pcp", "nat-pmp"], "upnp_http_ports":[]});
        permit["discovery_peers"] = json!(true);
        auth["hosts"] = permit["hosts"].clone();
        for field in [
            "interfaces",
            "allowed_endpoints",
            "listeners",
            "gateway_mapping",
            "discovery_peers",
        ] {
            auth["subjects"][0][field] = permit[field].clone();
        }
        let document = auth.to_string();
        permit["operator_authorization_sha256"] =
            json!(encode(&Sha256::digest(document.as_bytes())));
        let authority = expected(&document).authority([4; 32], local).unwrap();
        let child = spec(&permit).unwrap();
        assert_eq!(child.hosts[0].host, Host::Dockers);
        assert_eq!(child.hosts[0].group, Group::Home);
        assert_eq!(child.allowed_endpoints[0].host, Host::Dockers);
        let native = mint(&permit, &authority).unwrap();
        assert!(
            native
                .check_bind(Protocol::Udp, "192.168.2.5:48100".parse().unwrap())
                .is_ok()
        );
        assert!(
            native
                .check_mapping_target(
                    MappingProtocol::Pcp,
                    Protocol::Udp,
                    "192.168.2.1:5351".parse().unwrap()
                )
                .is_ok()
        );
        let mut narrowed = permit.clone();
        narrowed["allowed_endpoints"].as_array_mut().unwrap().pop();
        assert!(mint(&narrowed, &authority).is_ok());
        let mut wider = permit.clone();
        wider["allowed_endpoints"][1]["address"] = json!("219.218.158.30:48102");
        assert!(matches!(
            mint(&wider, &authority),
            Err(Error::Invalid("NATIVE_AUTHORITY_SUBSET"))
        ));
        for group in ["local", "work", "archlinux-lan"] {
            let mut wrong = permit.clone();
            wrong["hosts"][0]["network_group"] = json!(group);
            assert!(matches!(
                mint(&wrong, &authority),
                Err(Error::Invalid("NATIVE_HOST_BINDING"))
            ));
            let mut wrong = auth.clone();
            wrong["hosts"][0]["network_group"] = json!(group);
            assert!(matches!(
                expected(&wrong.to_string()).authority([4; 32], local),
                Err(Error::Invalid("NATIVE_HOST_BINDING"))
            ));
        }
        for (permit_pointer, auth_pointer, label) in [
            ("/hosts/0/name", "/hosts/0/name", "docker"),
            ("/hosts/0/network_group", "/hosts/0/network_group", "Home"),
            (
                "/allowed_endpoints/0/host",
                "/subjects/0/allowed_endpoints/0/host",
                "unknown",
            ),
        ] {
            let mut wrong = permit.clone();
            *wrong.pointer_mut(permit_pointer).unwrap() = json!(label);
            assert!(matches!(spec(&wrong), Err(Error::Invalid("NATIVE_JSON"))));
            let mut wrong = auth.clone();
            *wrong.pointer_mut(auth_pointer).unwrap() = json!(label);
            assert!(matches!(
                expected(&wrong.to_string()).authority([4; 32], local),
                Err(Error::Invalid("NATIVE_JSON"))
            ));
        }
    }
    #[test]
    fn authority_and_subsets_are_bound() {
        let (permit, auth, local) = fixture();
        let document = auth.to_string();
        let expected = expected(&document);
        let authority = expected.authority([4; 32], local).unwrap();
        assert!(mint(&permit, &authority).is_ok());
        assert!(expected.authority([5; 32], local).is_err());
        assert!(expected.authority([4; 32], [6; 32]).is_err());
        for (pointer, replacement) in [
            ("/hosts/0/public_key", json!(encode(&[8; 32]))),
            ("/allowed_endpoints/0/address", json!("192.0.2.3:49000")),
            ("/interfaces/0/index", json!(3)),
            ("/interfaces/0/addresses/0", json!("192.0.2.3")),
            ("/listeners/0/sources/0/prefix", json!(16)),
            ("/max_connections", json!(3)),
            ("/expires_at", json!(authority.expires_at + 1)),
            ("/local_node_id", json!(encode(&[6; 32]))),
            ("/network_id", json!(encode(&[5; 32]))),
        ] {
            let mut changed = permit.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            assert!(
                mint(&changed, &authority).is_err(),
                "accepted mutation at {pointer}"
            );
        }
        let mut narrowed = permit;
        narrowed["listeners"][0]["sources"][0]["prefix"] = json!(25);
        narrowed["max_connections"] = json!(1);
        assert!(mint(&narrowed, &authority).is_ok());
    }
    #[test]
    fn discovery_role_fields_are_strict_and_bound_to_authority() {
        let (permit, auth, local) = fixture();
        let document = auth.to_string();
        let authority = expected(&document).authority([4; 32], local).unwrap();
        let old = spec(&permit).unwrap();
        assert!(!old.public_dht && !old.discovery_peers);
        assert!(!authority.public_dht && !authority.discovery_peers);
        for role in ["public_dht", "discovery_peers"] {
            let mut child = permit.clone();
            child[role] = json!(true);
            assert!(mint(&child, &authority).is_err());
            child[role] = json!("true");
            assert!(parse::<RawPermit>(child.to_string().as_bytes()).is_err());
            let mut bad_auth = auth.clone();
            bad_auth["subjects"][0][role] = json!(1);
            assert!(parse::<RawAuthorization>(bad_auth.to_string().as_bytes()).is_err());
            let duplicate_permit = permit.to_string().replacen(
                "{",
                &format!("{{\"{role}\":true,\"{role}\":false,"),
                1,
            );
            assert!(parse::<RawPermit>(duplicate_permit.as_bytes()).is_err());
            let subject = auth["subjects"][0].to_string();
            let duplicated =
                subject.replacen("{", &format!("{{\"{role}\":true,\"{role}\":false,"), 1);
            let duplicate_auth = auth.to_string().replacen(&subject, &duplicated, 1);
            assert!(parse::<RawAuthorization>(duplicate_auth.as_bytes()).is_err());
            let mut wider = auth.clone();
            wider["subjects"][0][role] = json!(true);
            let wider_text = wider.to_string();
            let wider_authority = expected(&wider_text).authority([4; 32], local).unwrap();
            let mut narrowed = permit.clone();
            narrowed["operator_authorization_sha256"] =
                json!(encode(&Sha256::digest(wider_text.as_bytes())));
            assert!(mint(&narrowed, &wider_authority).is_ok());
        }
    }

    #[test]
    fn host_facade_keeps_one_shared_core_capability() {
        let (value, auth, local) = fixture();
        let authority = expected(&auth.to_string())
            .authority([4; 32], local)
            .unwrap();
        let permit = HostPermit {
            native: mint(&value, &authority).unwrap(),
        };
        let clone = permit.clone();
        assert_eq!(permit.network_id(), [4; 32]);
        assert_eq!(permit.local_node_id(), local);
        assert!(permit.core().check().is_ok());
        permit.close();
        assert!(clone.core().check().is_err());
    }

    #[test]
    fn deep_native_failure_defers_metadata_cleanup_until_operation_exit() {
        let (value, auth, local) = fixture();
        let authority = expected(&auth.to_string())
            .authority([4; 32], local)
            .unwrap();
        let permit = HostPermit {
            native: mint(&value, &authority).unwrap(),
        };
        let mut lab = crate::autonomy::tests::Lab::new(3);
        let peer = lab.nodes[1].id();
        let remote = lab.nodes[1].addresses().unwrap()[0];
        let node = &mut lab.nodes[0];
        let bound = node.addresses().unwrap()[0];
        node.pending.clear();
        for seed in [11, 12] {
            node.pending.insert(
                [seed; 16],
                crate::Pending {
                    packet: crate::Datagram {
                        next: peer,
                        address: remote,
                        socket: 0,
                        bytes: vec![0; 28],
                    },
                    next_at: 0,
                    attempt: 0,
                    probe: true,
                },
            );
        }
        // Private test attachment only: no native constructor or physical I/O is exercised.
        node.native = Some(permit.clone());
        permit.close();
        let result = node.native_operation(|node| {
            let result = node.maintain(1000, 0);
            assert!(result.is_err());
            assert!(node.sockets.is_empty());
            assert!(
                node.enrollment.is_some(),
                "outer call still owns this metadata"
            );
            assert_eq!(node.pending.len(), 1, "local retry must not be reinserted");
            result
        });
        assert!(result.is_err());
        assert_eq!(node.native_depth, 0);
        assert!(node.native.is_some());
        assert!(node.enrollment.is_none() && node.service_plane.is_none());
        assert!(node.pending.is_empty() && node.responses.is_empty());
        assert!(node.neighbors.is_empty() && node.routes.is_empty() && node.inbox.is_empty());
        let _freed_fd = std::net::UdpSocket::bind(bound).unwrap();
        assert!(node.poll(1000, 0).is_err());
        assert!(node.native.is_some() && node.pending.is_empty());
    }

    #[test]
    fn nested_native_unwind_restores_depth_and_cleans_only_at_outer_exit() {
        let mut lab = crate::autonomy::tests::Lab::new(2);
        let node = &mut lab.nodes[1];
        let bound = node.addresses().unwrap()[0];
        let sent = (node.stats.udp_sent_frames, node.stats.tcp_sent_frames);
        with_synthetic_native(node, &[], |node| {
            let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _: Result<()> = node.native_operation(|node| {
                    assert_eq!(node.native_depth, 1);
                    let inner = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let _: Result<()> = node.native_operation(|node| {
                            assert_eq!(node.native_depth, 2);
                            node.native.as_ref().unwrap().close();
                            assert!(node.check_native().is_err());
                            panic!("synthetic native unwind");
                        });
                    }));
                    assert!(inner.is_err());
                    assert_eq!(node.native_depth, 1);
                    assert!(node.enrollment.is_some() && !node.neighbors.is_empty());
                    std::panic::resume_unwind(inner.unwrap_err());
                });
            }));
            let payload = unwind.unwrap_err();
            assert_eq!(
                payload.downcast_ref::<&str>(),
                Some(&"synthetic native unwind")
            );
        });
        assert_closed(node, bound, sent);
    }

    #[test]
    fn every_authorization_subject_is_validated() {
        let (_, auth, local) = fixture();
        let mut changed = auth.clone();
        let mut other = changed["subjects"][0].clone();
        other["local_node_id"] = json!(encode(&[9; 32]));
        other["interfaces"][0]["addresses"][0] = json!("not-an-ip");
        changed["subjects"].as_array_mut().unwrap().push(other);
        assert!(
            expected(&changed.to_string())
                .authority([4; 32], local)
                .is_err()
        );
        let mut duplicate = auth.clone();
        let subject = duplicate["subjects"][0].clone();
        duplicate["subjects"].as_array_mut().unwrap().push(subject);
        assert!(
            expected(&duplicate.to_string())
                .authority([4; 32], local)
                .is_err()
        );
        let mut bad_source = auth;
        bad_source["source_manifest_sha256"] = json!(encode(&[9; 32]));
        assert!(
            expected(&bad_source.to_string())
                .authority([4; 32], local)
                .is_err()
        );
    }
    #[test]
    fn strict_named_schemas_reject_duplicates_and_unknowns_at_every_layer() {
        let (permit, auth, _) = fixture();
        let permit_text = permit.to_string();
        for (pointer, key) in [
            ("", "version"),
            ("/hosts/0", "name"),
            ("/interfaces/0", "index"),
            ("/allowed_endpoints/0", "host"),
            ("/listeners/0", "protocol"),
            ("/listeners/0/sources/0", "network"),
        ] {
            let object = permit.pointer(pointer).unwrap();
            let original = object.to_string();
            let duplicate = format!("{{\"{key}\":{},{}", object[key], &original[1..]);
            let changed = permit_text.replacen(&original, &duplicate, 1);
            assert!(
                parse::<RawPermit>(changed.as_bytes()).is_err(),
                "duplicate {pointer}/{key}"
            );
        }
        for pointer in [
            "",
            "/hosts/0",
            "/interfaces/0",
            "/allowed_endpoints/0",
            "/listeners/0",
            "/listeners/0/sources/0",
        ] {
            let mut changed = permit.clone();
            changed
                .pointer_mut(pointer)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("unknown".into(), json!(1));
            assert!(parse::<RawPermit>(changed.to_string().as_bytes()).is_err());
        }
        let auth_text = auth.to_string();
        for (pointer, key) in [
            ("", "version"),
            ("/subjects/0", "local_node_id"),
            ("/hosts/0", "name"),
            ("/subjects/0/interfaces/0", "index"),
            ("/subjects/0/allowed_endpoints/0", "host"),
            ("/subjects/0/listeners/0", "protocol"),
            ("/subjects/0/listeners/0/sources/0", "network"),
        ] {
            let object = auth.pointer(pointer).unwrap();
            let original = object.to_string();
            let duplicate = format!("{{\"{key}\":{},{}", object[key], &original[1..]);
            let changed = auth_text.replacen(&original, &duplicate, 1);
            assert!(parse::<RawAuthorization>(changed.as_bytes()).is_err());
        }
        for pointer in [
            "",
            "/subjects/0",
            "/hosts/0",
            "/subjects/0/interfaces/0",
            "/subjects/0/allowed_endpoints/0",
            "/subjects/0/listeners/0",
            "/subjects/0/listeners/0/sources/0",
        ] {
            let mut changed = auth.clone();
            changed
                .pointer_mut(pointer)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("unknown".into(), json!(1));
            assert!(parse::<RawAuthorization>(changed.to_string().as_bytes()).is_err());
        }
    }
    #[test]
    fn named_enums_require_json_strings_not_tagged_objects() {
        let (permit, authorization, _) = fixture();
        for (pointer, replacement) in [
            ("/hosts/0/name", json!({"local": null})),
            ("/hosts/0/network_group", json!({"local": null})),
            ("/allowed_endpoints/0/host", json!({"local": null})),
            ("/allowed_endpoints/0/protocol", json!({"udp": null})),
            ("/listeners/0/protocol", json!({"udp": null})),
        ] {
            let mut changed = permit.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            assert!(
                parse::<RawPermit>(changed.to_string().as_bytes()).is_err(),
                "accepted non-string enum at {pointer}"
            );
        }
        for (pointer, replacement) in [
            ("/hosts/0/name", json!({"local": null})),
            (
                "/subjects/0/allowed_endpoints/0/protocol",
                json!({"udp": null}),
            ),
        ] {
            let mut changed = authorization.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            assert!(parse::<RawAuthorization>(changed.to_string().as_bytes()).is_err());
        }
    }

    #[test]
    fn strict_numbers_utf8_and_size() {
        let (permit, _, _) = fixture();
        let text = permit.to_string();
        for value in ["true", "1.0", "1e0", "NaN", "-1", "256"] {
            let changed = text.replacen("\"version\":1", &format!("\"version\":{value}"), 1);
            assert!(parse::<RawPermit>(changed.as_bytes()).is_err());
        }
        assert!(parse::<RawPermit>(&[0xff]).is_err());
        assert!(parse::<RawPermit>(&vec![b' '; MAX_JSON + 1]).is_err());
        for invalid in [
            "0".repeat(64),
            "A".repeat(64),
            "1".repeat(63),
            "g".repeat(64),
        ] {
            assert!(hex::<32>(&invalid).is_err());
        }
    }
    #[test]
    fn fixed_build_values_fail_closed() {
        assert!(Expected::from_build_values(None, None, None, None).is_err());
        let (_, auth, _) = fixture();
        let document = auth.to_string();
        let source = encode(&[1; 32]);
        let review = encode(&[2; 32]);
        let hash = encode(&Sha256::digest(document.as_bytes()));
        assert!(
            Expected::from_build_values(Some(&source), Some(&review), Some(&hash), Some(&document))
                .is_ok()
        );
        for pins in [
            (None, Some(review.as_str()), Some(hash.as_str())),
            (Some(source.as_str()), None, Some(hash.as_str())),
            (Some(source.as_str()), Some(review.as_str()), None),
        ] {
            assert!(Expected::from_build_values(pins.0, pins.1, pins.2, Some(&document)).is_err());
        }
        assert!(
            Expected::from_build_values(Some(&source), Some(&review), Some(&hash), None).is_err()
        );
        assert!(
            Expected::from_build_values(
                Some(&source),
                Some(&review),
                Some(&source),
                Some(&document)
            )
            .is_err()
        );
        let oversized = " ".repeat(MAX_JSON + 1);
        assert!(
            Expected::from_build_values(
                Some(&source),
                Some(&review),
                Some(&hash),
                Some(&oversized)
            )
            .is_err()
        );
        if option_env!("MESH_NATIVE_SOURCE_SHA256").is_none()
            || option_env!("MESH_NATIVE_REVIEW_SHA256").is_none()
            || option_env!("MESH_NATIVE_AUTHORIZATION_SHA256").is_none()
            || option_env!("MESH_NATIVE_AUTHORIZATION_JSON").is_none()
        {
            assert!(Expected::build().is_err());
            assert!(load(Path::new("/nonexistent-native-permit"), [4; 32], [6; 32]).is_err());
        }
    }
    #[test]
    fn observed_kernel_facts_verify_only_declared_addresses() {
        let (permit, auth, local) = fixture();
        let authority = expected(&auth.to_string())
            .authority([4; 32], local)
            .unwrap();
        let capability = mint(&permit, &authority).unwrap();
        let interface = spec(&permit).unwrap().interfaces.remove(0);
        let mut observed = Observed {
            name: interface.name.clone(),
            index: interface.index,
            addresses: interface.addresses.iter().copied().collect(),
            physical: true,
        };
        assert!(check_observed(&interface, &observed).is_ok());
        // Every refusal names its own predicate: a device-class mismatch must never be reported
        // as a missing address, and vice versa.
        observed.physical = false;
        assert!(matches!(
            check_observed(&interface, &observed),
            Err(Error::Invalid("NATIVE_OS_PHYSICAL"))
        ));
        observed.physical = true;
        observed.index += 1;
        assert!(matches!(
            check_observed(&interface, &observed),
            Err(Error::Invalid("NATIVE_OS_INDEX"))
        ));
        observed.index = interface.index;
        observed.name = "tun0".into();
        assert!(matches!(
            check_observed(&interface, &observed),
            Err(Error::Invalid("NATIVE_OS_NAME"))
        ));
        observed.name = interface.name.clone();
        for address in ["192.0.2.3", "fe80::1"] {
            let address = address.parse::<IpAddr>().unwrap();
            observed.addresses.insert(address);
            assert!(check_observed(&interface, &observed).is_ok());
            assert!(capability.interface_index(address).is_err());
            assert!(
                capability
                    .check_bind(Protocol::Udp, SocketAddr::new(address, 49001))
                    .is_err()
            );
        }
        observed.addresses.remove(&interface.addresses[0]);
        assert!(matches!(
            check_observed(&interface, &observed),
            Err(Error::Invalid("NATIVE_OS_ADDRESS"))
        ));
    }

    /// The declared-predicate split must match the real kernel, not a hand-built `Observed`.
    ///
    /// The host is read through the same `getifaddrs` aggregation the loader uses: one interface
    /// has several address records, and `physical` is the `/sys/class/net/<name>/device` fact. A
    /// virtual link (`lo`) is reported as `NATIVE_OS_PHYSICAL` before any address is compared, so
    /// the historical "veth fails NATIVE_OS_INTERFACE" collapse is now two distinct verdicts.
    #[test]
    fn real_interface_records_report_the_device_class_before_addresses() {
        let lo = Interface {
            name: "lo".into(),
            index: 1,
            addresses: vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ],
        };
        let kernel = kernel(&lo).expect("loopback exists on every Linux host");
        assert_eq!(kernel.index, 1);
        // Several records for one name (v4, v6, and often a link-local) collapse into one set.
        assert!(kernel.addresses.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(kernel.addresses.contains(&IpAddr::V6(Ipv6Addr::LOCALHOST)));
        // `loopback` is only compiled in for the isolated fixture build; the device class below
        // is the production predicate every build shares.
        #[cfg(feature = "isolated-kernel-fixture")]
        assert!(kernel.loopback);
        assert!(
            !kernel.physical,
            "a virtual link must never report a device symlink"
        );
        // `observe` refuses `lo` by name for the production policy, so this predicate is checked
        // directly: the device class is the first thing that makes a virtual interface ineligible.
        let observed = Observed {
            name: lo.name.clone(),
            index: lo.index,
            addresses: kernel.addresses.clone(),
            physical: kernel.physical,
        };
        assert!(matches!(
            check_observed(&lo, &observed),
            Err(Error::Invalid("NATIVE_OS_PHYSICAL"))
        ));
        // The same records with only the device class corrected are accepted, which proves the
        // refusal above was the device class and nothing else.
        let physical = Observed {
            physical: true,
            ..observed
        };
        assert!(check_observed(&lo, &physical).is_ok());
        // A declared address the kernel does not have is the address predicate, not the class.
        let missing = Interface {
            addresses: vec!["192.0.2.1".parse().unwrap()],
            ..lo.clone()
        };
        let physical = Observed {
            addresses: lo.addresses.iter().copied().collect(),
            ..physical
        };
        assert!(matches!(
            check_observed(&missing, &physical),
            Err(Error::Invalid("NATIVE_OS_ADDRESS"))
        ));
    }
    #[cfg(feature = "isolated-kernel-fixture")]
    #[test]
    fn isolated_fixture_constructor_rejects_the_host_namespace() {
        use std::os::unix::fs::MetadataExt;
        let (value, auth, local) = fixture();
        let authority = expected(&auth.to_string())
            .authority([4; 32], local)
            .unwrap();
        let spec = spec(&value).unwrap();
        let userns = std::fs::metadata("/proc/self/ns/user").unwrap().ino();
        let netns = std::fs::metadata("/proc/self/ns/net").unwrap().ino();
        // The current (host) namespaces can never become the isolated pair.
        for (host_userns, host_netns) in [(userns, netns), (0, netns), (userns, 0)] {
            assert!(
                HostPermit::isolated_fixture(spec.clone(), &authority, host_userns, host_netns)
                    .is_err()
            );
        }
        // Even with distinct anchors the host uid map and capabilities fail the fixture checks.
        assert!(
            HostPermit::isolated_fixture(
                spec,
                &authority,
                userns.wrapping_add(1),
                netns.wrapping_add(1),
            )
            .is_err()
        );
    }
    struct Temp(std::path::PathBuf);
    impl Temp {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "mesh-permit-{}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn protected_file_requires_exact_mode_owner_regular_and_no_follow() {
        let temp = Temp::new();
        let path = temp.0.join("permit.json");
        let (permit, _, _) = fixture();
        std::fs::write(&path, permit.to_string()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_protected(&path).is_ok());
        let metadata = std::fs::metadata(&path).unwrap();
        assert!(check_file_metadata(&metadata, metadata.uid().wrapping_add(1)).is_err());
        for mode in [0o400, 0o640, 0o604, 0o700, 0o1600, 0o2600, 0o4600] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(read_protected(&path).is_err(), "accepted mode {mode:o}");
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = temp.0.join("link");
        symlink(&path, &link).unwrap();
        assert!(read_protected(&link).is_err());
        assert!(read_protected(&temp.0.join("missing")).is_err());
        assert!(read_protected(&temp.0).is_err());
        let fifo = temp.0.join("fifo");
        let fifo_name = CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: the NUL-terminated path belongs to this test's private temporary directory.
        assert_eq!(unsafe { libc::mkfifo(fifo_name.as_ptr(), 0o600) }, 0);
        assert!(read_protected(&fifo).is_err());
        std::fs::write(&path, vec![b' '; MAX_JSON + 1]).unwrap();
        assert!(read_protected(&path).is_err());
    }
    #[cfg(feature = "isolated-kernel-fixture")]
    #[test]
    fn fixture_isolated_dht_role_is_explicit_and_bounded() {
        let source = "31".repeat(32);
        let build = |body: &str| {
            let document = format!(
                "{{\"version\":1, \"purpose\":\"isolated_kernel_fixture_authorization\",\
                 \"source_manifest_sha256\":\"{source}\", \"created_at\":10, \"expires_at\":90,\
                 \"cleanup_id\":\"{}\", {body}}}",
                "34".repeat(16)
            );
            let hash = encode(&Sha256::digest(document.as_bytes()));
            fixture_authority(
                Expected::from_build_values(
                    Some(&source),
                    Some(&"32".repeat(32)),
                    Some(&hash),
                    Some(&document),
                )
                .unwrap(),
                20,
            )
        };
        // Absent field leaves the role disabled, so older grants behave exactly as before.
        assert!(
            build("\"public_dht\":false")
                .unwrap()
                .isolated_dht
                .is_empty()
        );
        // The grant is a role container: it may hand out a mapping and the dynamic-peer role, so a
        // fixture can run a publisher and a dialer in different specs.
        assert!(
            build(
                "\"public_dht\":false, \"discovery_peers\":true, \"gateway_mapping\":{\
                 \"gateway\":\"11.0.0.3\", \"mesh\":\"11.0.0.1:47817\", \
                 \"protocols\":[\"nat-pmp\"], \"upnp_http_ports\":[]}"
            )
            .is_ok(),
            "a grant may pair a mapping with the dynamic-peer role"
        );
        // A single mapping spec still may not carry the role; that gate is unchanged.
        let mapping = GatewayMapping {
            gateway: Ipv4Addr::new(11, 0, 0, 3),
            mesh: SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 1), 47817),
            protocols: vec![MappingProtocol::NatPmp],
            upnp_http_ports: Vec::new(),
        };
        assert!(strict_fixture_mapping(&mapping, false, false).is_ok());
        // The authorized relaxation: a mapping spec may also hold the dynamic-peer role, because
        // the fixture relays a dial to the mapped tuple and the publisher must admit it.
        assert!(strict_fixture_mapping(&mapping, false, true).is_ok());
        // The fixture may serve IGD HTTP on its own fixed range, and nowhere else.
        let mut served = mapping.clone();
        served.protocols = vec![MappingProtocol::NatPmp, MappingProtocol::Upnp];
        served.upnp_http_ports = vec![49_152];
        assert!(strict_fixture_mapping(&served, false, true).is_ok());
        for port in [49_151, 49_156, 80] {
            let mut outside = served.clone();
            outside.upnp_http_ports = vec![port];
            assert_eq!(
                strict_fixture_mapping(&outside, false, true)
                    .err()
                    .unwrap()
                    .to_string(),
                "FIXTURE_MAPPING_DENIED",
                "port {port}"
            );
        }
        // The public role stays refused for any mapping spec.
        assert_eq!(
            strict_fixture_mapping(&mapping, true, true)
                .err()
                .unwrap()
                .to_string(),
            "FIXTURE_MAPPING_DENIED"
        );
        let enabled = build("\"public_dht\":false, \"isolated_dht\":[\"11.0.0.2:6881\"]").unwrap();
        assert_eq!(enabled.isolated_dht, ["11.0.0.2:6881".parse().unwrap()]);
        // The role and the public role never merge, and only testnet tuples are accepted.
        for bad in [
            "\"public_dht\":true, \"isolated_dht\":[\"11.0.0.2:6881\"]",
            "\"public_dht\":false, \"isolated_dht\":[\"11.0.0.4:6881\"]",
            "\"public_dht\":false, \"isolated_dht\":[\"11.0.0.2:6884\"]",
            "\"public_dht\":false, \"isolated_dht\":[\"8.8.8.8:6881\"]",
            "\"public_dht\":false, \"isolated_dht\":[\"11.0.0.2:6881\",\"11.0.0.2:6881\"]",
        ] {
            assert_eq!(
                build(bad).err().unwrap().to_string(),
                "FIXTURE_ISOLATED_DHT_DENIED",
                "{bad}"
            );
        }
    }
    #[cfg(feature = "isolated-kernel-fixture")]
    #[test]
    fn fixture_discovery_precheck_binds_both_specs_to_fixed_authority() {
        let source = "31".repeat(32);
        let document = json!({"version":1, "purpose":"isolated_kernel_fixture_authorization",
            "source_manifest_sha256":source, "created_at":10, "expires_at":90,
            "cleanup_id":"34".repeat(16), "public_dht":true, "discovery_peers":true})
        .to_string();
        let hash = encode(&Sha256::digest(document.as_bytes()));
        let build = fixture_authority(
            Expected::from_build_values(
                Some(&source),
                Some(&"32".repeat(32)),
                Some(&hash),
                Some(&document),
            )
            .unwrap(),
            20,
        )
        .unwrap();
        let (value, _, _) = fixture();
        let mut authority = spec(&value).unwrap();
        authority.pins = build.pins.clone();
        authority.cleanup_id = build.cleanup_id;
        authority.created_at = 10;
        authority.expires_at = 90;
        authority.public_dht = true;
        authority.discovery_peers = true;
        let child = authority.clone();
        assert!(check_fixture_discovery_authority(&child, &authority, &build).is_ok());

        let changes: &[fn(&mut Spec)] = &[
            |s| s.pins.source = [9; 32],
            |s| s.pins.review = [9; 32],
            |s| s.pins.authorization = [9; 32],
            |s| s.cleanup_id = [9; 16],
            |s| s.created_at = 9,
            |s| s.expires_at = 91,
            |s| s.expires_at = s.created_at,
        ];
        for change in changes {
            let mut bad = child.clone();
            change(&mut bad);
            assert!(check_fixture_discovery_authority(&bad, &authority, &build).is_err());
            assert!(check_fixture_discovery_authority(&child, &bad, &build).is_err());
        }
        for role in 0..2 {
            let mut denied = FixtureAuthorization {
                pins: build.pins.clone(),
                created_at: build.created_at,
                expires_at: build.expires_at,
                cleanup_id: build.cleanup_id,
                public_dht: true,
                discovery_peers: true,
                gateway_mapping: None,
                isolated_dht: Vec::new(),
            };
            if role == 0 {
                denied.public_dht = false;
            } else {
                denied.discovery_peers = false;
            }
            assert!(check_fixture_discovery_authority(&child, &authority, &denied).is_err());
            let mut narrowed = authority.clone();
            if role == 0 {
                narrowed.public_dht = false;
            } else {
                narrowed.discovery_peers = false;
            }
            assert!(check_fixture_discovery_authority(&child, &narrowed, &build).is_err());
        }
        let mut narrowed = authority.clone();
        narrowed.created_at += 1;
        assert!(check_fixture_discovery_authority(&child, &narrowed, &build).is_err());
        assert!(
            fixture_authority(
                Expected::from_build_values(
                    Some(&source),
                    Some(&"32".repeat(32)),
                    Some(&hash),
                    Some(&document),
                )
                .unwrap(),
                90
            )
            .is_err()
        );
        assert!(Expected::from_build_values(None, None, None, None).is_err());
    }
    #[cfg(feature = "isolated-kernel-fixture")]
    #[test]
    fn mapping_fixture_metadata_requires_strict_independent_layers() {
        let source = "31".repeat(32);
        let mapping = json!({"gateway":"11.0.0.3", "mesh":"11.0.0.1:47817",
            "protocols":["pcp", "nat-pmp"], "upnp_http_ports":[]});
        let document = json!({"version":1,"purpose":"isolated_kernel_fixture_authorization",
            "source_manifest_sha256":source,"created_at":10,"expires_at":90,
            "cleanup_id":"34".repeat(16),"gateway_mapping":mapping});
        let decode = |value: &Value| {
            let text = value.to_string();
            fixture_authority(expected(&text), 20)
        };
        // This helper uses fixed test pins, not HostPermit or socket authority.
        let mut document = document;
        document["source_manifest_sha256"] = json!(encode(&[1; 32]));
        let build = decode(&document).unwrap();
        let (value, _, _) = fixture();
        let mut parent = spec(&value).unwrap();
        parent.pins = build.pins.clone();
        parent.cleanup_id = build.cleanup_id;
        parent.created_at = 10;
        parent.expires_at = 90;
        parent.gateway_mapping = build.gateway_mapping.clone();
        let mut child = parent.clone();
        child.gateway_mapping.as_mut().unwrap().protocols = vec![MappingProtocol::Pcp];
        assert!(fixture_mapping_ready(&child, &parent, &build).is_ok());
        for (field, replacement) in [
            ("protocols", json!([])),
            ("protocols", json!(["pcp", "pcp"])),
            ("protocols", json!(["upnp"])),
            ("gateway", json!("11.0.0.2")),
            ("mesh", json!("11.0.0.2:47817")),
            ("upnp_http_ports", json!([49000])),
        ] {
            let mut bad = document.clone();
            bad["gateway_mapping"][field] = replacement;
            assert!(decode(&bad).is_err(), "build {field}");
        }
        // The grant may carry the dynamic-peer role next to a mapping (a fixture needs both, in
        // different specs), but it may never carry the public role.
        let mut peers = document.clone();
        peers["discovery_peers"] = json!(true);
        assert!(
            decode(&peers).is_ok(),
            "a grant may pair a mapping with the peer role"
        );
        let mut public = document.clone();
        public["public_dht"] = json!(true);
        assert!(decode(&public).is_err());
        let changes: &[fn(&mut Spec)] = &[
            |s| s.gateway_mapping.as_mut().unwrap().protocols.clear(),
            |s| {
                s.gateway_mapping.as_mut().unwrap().protocols =
                    vec![MappingProtocol::Pcp, MappingProtocol::Pcp]
            },
            |s| {
                let m = s.gateway_mapping.as_mut().unwrap();
                m.protocols = vec![MappingProtocol::Upnp];
                m.upnp_http_ports = vec![49000];
            },
            |s| s.gateway_mapping.as_mut().unwrap().gateway = Ipv4Addr::new(11, 0, 0, 2),
            |s| s.gateway_mapping.as_mut().unwrap().mesh.set_port(47819),
            |s| s.public_dht = true,
            |s| s.discovery_peers = true,
            |s| s.pins.review = [9; 32],
            |s| s.cleanup_id = [9; 16],
            |s| s.expires_at = 91,
        ];
        for change in changes {
            let mut bad = child.clone();
            change(&mut bad);
            assert!(fixture_mapping_ready(&bad, &parent, &build).is_err());
            let mut bad = parent.clone();
            change(&mut bad);
            assert!(fixture_mapping_ready(&child, &bad, &build).is_err());
        }
        let mut narrowed = parent.clone();
        narrowed.gateway_mapping.as_mut().unwrap().protocols = vec![MappingProtocol::NatPmp];
        assert!(fixture_mapping_ready(&child, &narrowed, &build).is_err());
        assert!(fixture_authority(expected(&document.to_string()), 90).is_err());
    }
    #[cfg(feature = "isolated-kernel-fixture")]
    #[test]
    fn isolated_build_authority_requires_exact_source_purpose_window_and_fresh_cleanup() {
        let source = "31".repeat(32);
        let good = serde_json::json!({"version":1,"purpose":"isolated_kernel_fixture_authorization",
            "source_manifest_sha256":source,"created_at":10,"expires_at":90,"cleanup_id":"34".repeat(16)});
        let check = |value: serde_json::Value, wall| {
            let document = value.to_string();
            let authorization = Sha256::digest(document.as_bytes())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            let expected = Expected::from_build_values(
                Some(&source),
                Some(&"32".repeat(32)),
                Some(&authorization),
                Some(&document),
            )
            .unwrap();
            fixture_authority(expected, wall)
        };
        let defaults = check(good.clone(), 10).unwrap();
        assert!(!defaults.public_dht && !defaults.discovery_peers);
        for role in ["public_dht", "discovery_peers"] {
            let mut enabled = good.clone();
            enabled[role] = json!(true);
            let authority = check(enabled.clone(), 10).unwrap();
            assert_eq!(authority.public_dht, role == "public_dht");
            assert_eq!(authority.discovery_peers, role == "discovery_peers");
            enabled[role] = json!("true");
            assert!(check(enabled, 10).is_err());
        }
        assert!(check(good.clone(), 89).is_ok());
        assert!(check(good.clone(), 9).is_err());
        assert!(check(good.clone(), 90).is_err());
        for (field, value) in [
            (
                "purpose",
                serde_json::json!("real_network_test_authorization"),
            ),
            ("source_manifest_sha256", serde_json::json!("35".repeat(32))),
            ("expires_at", serde_json::json!(101)),
            ("cleanup_id", serde_json::json!("00".repeat(16))),
            ("unknown", serde_json::json!(true)),
        ] {
            let mut changed = good.clone();
            changed[field] = value;
            assert!(check(changed, 15).is_err(), "accepted {field}");
        }
    }
}
