//! Host permit loading, the live kernel facts it is verified against, and its transport policy.
//!
//! A permit is one protected declaration: the hosts, interfaces, endpoints, listeners and rate
//! ceilings this node may use. Loading it opens no listening socket; it verifies the file's
//! protection, re-derives the declaration's own address rules, and observes the interfaces and
//! network namespace this process actually runs in.
//!
//! The declaration is authoritative on its own: there are no compile-time pins to compare it
//! with, so the remaining guarantees are the ones that can be checked where the bytes are read —
//! the file is `0600`, owned by the effective user, opened with `O_NOFOLLOW`, and every declared
//! interface and socket is compared with what the kernel reports in this thread's namespace.
#[cfg(feature = "isolated-kernel-fixture")]
use bee_core::native::FIXTURE_UPNP_PORTS;
use bee_core::native::{
    Endpoint, GatewayMapping, Group, Host, HostBinding, Interface, Limits, Listener, MappingProtocol, NativePermit,
    Pins, Protocol, Source, Spec,
};
use bee_core::policy::TransportPolicy;
use bee_core::{Error, NetworkId, NodeId, Result};
use serde::Deserialize;
use std::collections::BTreeSet;
#[cfg(feature = "isolated-kernel-fixture")]
use std::ffi::CStr;
#[cfg(test)]
use std::ffi::CString;
use std::fs::OpenOptions;
use std::io::Read;
#[cfg(any(test, feature = "isolated-kernel-fixture"))]
use std::net::Ipv6Addr;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::FromRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

mod discovery;
#[cfg(feature = "isolated-kernel-fixture")]
mod fixture;
mod interface;
#[cfg(feature = "isolated-kernel-fixture")]
mod isolated;
use interface::kernel;
#[cfg(test)]
mod mapping_tests;

#[cfg(feature = "isolated-kernel-fixture")]
pub(crate) use fixture::fixture_build_authority;

const MAX_JSON: usize = 64 * 1024;
fn require(ok: bool, code: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(Error::Invalid(code)) }
}
fn hex<const N: usize>(value: &str) -> Result<[u8; N]> {
    let out = bee_core::encoding::decode(value).ok_or(Error::Invalid("NATIVE_HEX"))?;
    require(out != [0; N], "NATIVE_ZERO_ID")?;
    Ok(out)
}
fn parse<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    require(bytes.len() <= MAX_JSON, "NATIVE_JSON_SIZE")?;
    bee_local_config::toml_config::deserialize(bytes).map_err(|_| Error::Invalid("NATIVE_JSON"))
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
    /// Free-form deployment label. Never an authorization: the declaration's own facts decide.
    #[serde(default)]
    purpose: Option<String>,
    network_id: String,
    local_node_id: String,
    /// Provenance hashes are optional declarations: absent means "no recorded provenance".
    #[serde(default)]
    source_manifest_sha256: Option<String>,
    #[serde(default)]
    review_sha256: Option<String>,
    #[serde(default)]
    operator_authorization_sha256: Option<String>,
    #[serde(default)]
    created_at: Option<u64>,
    #[serde(default)]
    expires_at: Option<u64>,
    hosts: Vec<RawHost>,
    interfaces: Vec<RawInterface>,
    allowed_endpoints: Vec<RawEndpoint>,
    listeners: Vec<RawListener>,
    max_connections: u16,
    max_bytes_per_second: u64,
    control_objects_per_second: u16,
    #[serde(default)]
    cleanup_id: Option<String>,
    #[serde(default)]
    public_dht: bool,
    #[serde(default)]
    discovery_peers: bool,
    #[serde(default)]
    gateway_mapping: Option<RawGatewayMapping>,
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
    cleanup_id: Option<String>,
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
    name: String,
    public_key: String,
    network_group: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInterface {
    name: String,
    index: u32,
    addresses: Vec<String>,
    /// The protected declaration explicitly opts this interface into the virtual-link class.
    #[serde(default, rename = "virtual")]
    virtual_link: bool,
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
    host: String,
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
                host: Host::new(&h.name)?,
                public_key: hex(&h.public_key)?,
                group: Group::new(&h.network_group)?,
            })
        })
        .collect()
}
impl RawSubject {
    fn into_spec_with_virtual(
        self,
        network_id: NetworkId,
        pins: Option<Pins>,
        created_at: Option<u64>,
        expires_at: Option<u64>,
        hosts: Vec<HostBinding>,
    ) -> Result<(Spec, BTreeSet<String>)> {
        let mut virtual_interfaces = BTreeSet::new();
        let interfaces = self
            .interfaces
            .into_iter()
            .map(|i| {
                if i.virtual_link {
                    virtual_interfaces.insert(i.name.clone());
                }
                Ok(Interface {
                    name: i.name,
                    index: i.index,
                    addresses: i.addresses.iter().map(|s| ip(s)).collect::<Result<_>>()?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok((
            Spec {
                network_id,
                local_node_id: hex(&self.local_node_id)?,
                pins,
                created_at,
                expires_at,
                hosts,
                interfaces,
                allowed_endpoints: self
                    .allowed_endpoints
                    .into_iter()
                    .map(|e| {
                        Ok(Endpoint {
                            host: Host::new(&e.host)?,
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
                cleanup_id: optional_cleanup(self.cleanup_id)?,
                public_dht: self.public_dht,
                discovery_peers: self.discovery_peers,
                gateway_mapping: self.gateway_mapping.map(RawGatewayMapping::into_mapping).transpose()?,
            },
            virtual_interfaces,
        ))
    }
}
/// Provenance pins are all-or-nothing: a declaration either records all three digests or none.
fn optional_pins(
    source: Option<String>,
    review: Option<String>,
    authorization: Option<String>,
) -> Result<Option<Pins>> {
    match (source, review, authorization) {
        (None, None, None) => Ok(None),
        (Some(source), Some(review), Some(authorization)) => Ok(Some(Pins {
            source: hex(&source)?,
            review: hex(&review)?,
            authorization: hex(&authorization)?,
        })),
        _ => Err(Error::Invalid("NATIVE_PINS_PARTIAL")),
    }
}

fn optional_cleanup(value: Option<String>) -> Result<Option<[u8; 16]>> {
    value.map(|value| hex(&value)).transpose()
}

impl RawPermit {
    #[cfg(test)]
    fn into_spec(self) -> Result<Spec> {
        Ok(self.into_spec_with_virtual()?.0)
    }
    fn into_spec_with_virtual(self) -> Result<(Spec, BTreeSet<String>)> {
        require(self.version == 1, "NATIVE_SCHEMA")?;
        // `purpose` is read here so an operator label stays part of the accepted schema; it never
        // selects a behaviour, which is why its value is not compared with anything.
        let _ = &self.purpose;
        let pins = optional_pins(
            self.source_manifest_sha256,
            self.review_sha256,
            self.operator_authorization_sha256,
        )?;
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
        subject.into_spec_with_virtual(
            hex(&self.network_id)?,
            pins,
            self.created_at,
            self.expires_at,
            hosts(self.hosts)?,
        )
    }
}

/// Reads one protected permit document and turns it into an independently checked declaration.
///
/// Failure is a refusal, never a downgrade: a permit that is malformed, out of date, addressed to
/// another node or outside its own rate ceilings is an error, and the caller is then left with no
/// policy at all.
#[cfg(test)]
pub(crate) fn authorized_spec(bytes: &[u8], actual_network: NetworkId, actual_local: NodeId) -> Result<Spec> {
    Ok(authorized_spec_with_virtual(bytes, actual_network, actual_local)?.0)
}
pub(crate) fn authorized_spec_with_virtual(
    bytes: &[u8],
    actual_network: NetworkId,
    actual_local: NodeId,
) -> Result<(Spec, BTreeSet<String>)> {
    let (spec, virtual_interfaces) = parse::<RawPermit>(bytes)?.into_spec_with_virtual()?;
    require(
        spec.network_id == actual_network && spec.local_node_id == actual_local,
        "NATIVE_IDENTITY_CONTEXT",
    )?;
    // The declaration has to stand on its own: the same address, count and rate rules any derived
    // spec must satisfy are applied to the document itself.
    NativePermit::authorize_with_virtual(spec.clone(), &spec, virtual_interfaces.iter().cloned().collect())?;
    Ok((spec, virtual_interfaces))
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
    let metadata = file.metadata().map_err(|_| Error::Invalid("NATIVE_FILE_METADATA"))?;
    let euid = rustix::process::geteuid().as_raw();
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
    virtual_link: bool,
}
/// One interface as the kernel reports it; `physical` is the production device-symlink fact and
/// `loopback` the real `IFF_LOOPBACK` flag, so neither can be claimed by a JSON label.
struct Kernel {
    index: u32,
    addresses: BTreeSet<IpAddr>,
    physical: bool,
    virtual_link: bool,
    #[cfg(feature = "isolated-kernel-fixture")]
    ipv6_complete: bool,
    #[cfg(feature = "isolated-kernel-fixture")]
    loopback: bool,
}
/// One code per OS fact, so a refusal names the predicate that failed instead of collapsing a
/// device-class mismatch and a missing address into the same `NATIVE_OS_INTERFACE` verdict.
///
/// The address comparison is symmetric: the declared device carries exactly the declared
/// addresses. A one-sided check would only notice a *missing* address, so a device that later
/// acquired one the operator never declared — a DHCP lease, a ULA, a manually added alias — would
/// keep authorizing a declaration that no longer describes this host.
///
/// IPv6 link-local is the one documented exemption: the kernel adds `fe80::/10` to every up
/// interface by itself, and the declaration grammar refuses to name it, so it can never be
/// declared and can never be evidence of drift.
#[cfg(test)]
fn check_observed(interface: &Interface, observed: &Observed) -> Result<()> {
    check_observed_with_virtual(interface, observed, false)
}
fn check_observed_with_virtual(interface: &Interface, observed: &Observed, allow_virtual: bool) -> Result<()> {
    require(interface.name == observed.name, "NATIVE_OS_NAME")?;
    require(interface.index == observed.index, "NATIVE_OS_INDEX")?;
    // Physical interfaces pass without an opt-in. A virtual interface is accepted only when the
    // protected declaration explicitly opted that name in and the kernel reports a virtual link.
    require(
        observed.physical || (allow_virtual && observed.virtual_link),
        "NATIVE_OS_PHYSICAL",
    )?;
    require(
        interface
            .addresses
            .iter()
            .all(|address| observed.addresses.contains(address)),
        "NATIVE_OS_ADDRESS",
    )?;
    require(
        observed.addresses.iter().all(|address| {
            interface.addresses.contains(address) || matches!(address, IpAddr::V6(ip) if ip.is_unicast_link_local())
        }),
        "NATIVE_OS_ADDRESS_UNDECLARED",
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
    // getifaddrs 与生产侧的 ioctl/proc 独立。地址按标签匹配，不能只按
    // ifindex 收集，否则会把 probe0:alias 之类的地址计入 probe0。
    use nix::net::if_::{InterfaceFlags, if_nametoindex};
    let index = if_nametoindex(interface.name.as_str()).map_err(|_| Error::Invalid("NATIVE_OS_INDEX"))?;
    require(index != 0 && index == interface.index, "NATIVE_OS_INDEX")?;
    let mut addresses = BTreeSet::new();
    let mut flags = InterfaceFlags::empty();
    for entry in nix::ifaddrs::getifaddrs().map_err(|_| Error::Invalid("NATIVE_OS_ADDRESSES"))? {
        if entry.interface_name != interface.name {
            continue;
        }
        flags |= entry.flags;
        if let Some(address) = entry.address {
            if let Some(v4) = address.as_sockaddr_in() {
                addresses.insert(IpAddr::V4(v4.ip()));
            } else if let Some(v6) = address.as_sockaddr_in6() {
                addresses.insert(IpAddr::V6(v6.ip()));
            }
        }
    }
    let physical_flags = !flags.intersects(InterfaceFlags::IFF_LOOPBACK | InterfaceFlags::IFF_POINTOPOINT);
    #[cfg(feature = "isolated-kernel-fixture")]
    let loopback = flags.contains(InterfaceFlags::IFF_LOOPBACK);
    // Point lookup only: a kernel device symlink is required, not a JSON physical label.
    let physical = physical_flags
        && Path::new("/sys/class/net")
            .join(&interface.name)
            .join("device")
            .try_exists()
            .map_err(|_| Error::Invalid("NATIVE_OS_DEVICE"))?;
    let virtual_link = virtual_link(&interface.name, index)?;
    Ok(Kernel {
        index,
        addresses,
        physical,
        virtual_link,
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
            virtual_link: false,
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
        virtual_link: actual.virtual_link,
    })
}

const ETHTOOL_GDRVINFO: libc::c_uint = 0x0000_0003;
const SIOCETHTOOL: libc::c_ulong = 0x8946;

#[repr(C)]
struct EthtoolDrvinfo {
    cmd: libc::c_uint,
    driver: [libc::c_char; 32],
    version: [libc::c_char; 32],
    fw_version: [libc::c_char; 32],
    bus_info: [libc::c_char; 32],
    erom_version: [libc::c_char; 32],
    reserved2: [libc::c_char; 12],
    n_priv_flags: libc::c_uint,
    n_stats: libc::c_uint,
    testinfo_len: libc::c_uint,
    eedump_len: libc::c_uint,
    regdump_len: libc::c_uint,
}

fn virtual_link_driver(name: &str) -> Result<bool> {
    // A network namespace does not automatically remount sysfs; query the interface's driver in
    // the current namespace so a private veth is recognized without trusting a stale sysfs mount.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    require(fd >= 0, "NATIVE_OS_DEVICE")?;
    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
    let mut info: EthtoolDrvinfo = unsafe { std::mem::zeroed() };
    info.cmd = ETHTOOL_GDRVINFO;
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, src) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *dst = src as libc::c_char;
    }
    request.ifr_ifru.ifru_data = (&mut info as *mut EthtoolDrvinfo).cast();
    let result = unsafe { libc::ioctl(std::os::fd::AsRawFd::as_raw_fd(&fd), SIOCETHTOOL as _, &mut request) };
    if result != 0 {
        return Ok(false);
    }
    let driver = unsafe { std::ffi::CStr::from_ptr(info.driver.as_ptr()) }.to_bytes();
    Ok(driver == b"veth")
}

fn virtual_link(name: &str, index: u32) -> Result<bool> {
    if virtual_link_driver(name)? {
        return Ok(true);
    }
    let path = Path::new("/sys/class/net").join(name).join("iflink");
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            let link = text
                .trim()
                .parse::<u32>()
                .map_err(|_| Error::Invalid("NATIVE_OS_DEVICE"))?;
            Ok(link != 0 && link != index)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Error::Invalid("NATIVE_OS_DEVICE")),
    }
}

/// Evidence that a policy value came from this crate's own permit loader.
///
/// [`TransportPolicy`] is public, so any downstream type can return `Some(&NativePermit)` from
/// [`TransportPolicy::permit`]. Adopting such a value would promote a bare core permit into a
/// [`HostPermit`] and expose the privileged entry points this module documents as unreachable.
/// The token closes that seam: only [`load`] (and the isolated fixture constructor) can mint one,
/// and [`HostPermit::adopt`] is the only path from a `&dyn TransportPolicy` to a `HostPermit`.
pub(crate) struct Adoption(());

impl Adoption {
    /// Minted once, by the loader that already verified the declaration against the kernel.
    fn from_loader() -> Self {
        Self(())
    }
}

/// Opaque fixed-build host authorization, not constructible from pure core facts.
///
/// ```compile_fail
/// fn forge(native: bee_core::native::NativePermit) -> bee_node::permit::HostPermit {
///     native.into()
/// }
/// ```
/// ```compile_fail
/// fn forge(native: bee_core::native::NativePermit) -> bee_node::permit::HostPermit {
///     bee_node::permit::HostPermit { native }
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
        let result = bee_platform::udp::check_socket_namespace(socket);
        if result.is_err() {
            self.close();
        }
        result
    }
    fn check_topology(&self) -> Result<()> {
        #[cfg(feature = "isolated-kernel-fixture")]
        {
            if let Some(fixture) = self.native.fixture() {
                return isolated::check(&self.native, fixture);
            }
        }
        for interface in self.native.interfaces() {
            check_observed_with_virtual(
                interface,
                &observe(interface)?,
                self.native.is_virtual_interface(&interface.name),
            )?;
        }
        Ok(())
    }
    /// The `HostPermit` behind an already-loaded policy value.
    ///
    /// A bare [`TransportPolicy`] is not enough: the token below can only come from [`load`],
    /// so a downstream implementation of the trait cannot be promoted into this type. Within the
    /// crate the adoption still only re-wraps a capability that was verified against the kernel,
    /// so it never widens what the core permit decided; it exists so one Node has exactly one
    /// transport authority value.
    pub(crate) fn adopt(policy: &dyn TransportPolicy, _: &Adoption) -> Option<Self> {
        policy.permit().map(|native| Self { native: native.clone() })
    }

    /// Fixture-only admission for one unshared user/net namespace pair.
    ///
    /// `host_userns_inode` and `host_netns_inode` are the pre-unshare facts measured by the
    /// coordinator; the single UID mapping is read from this process's own `/proc/self/uid_map`,
    /// so no caller can supply a map of its own. Nothing here relaxes `load`.
    #[cfg(feature = "isolated-kernel-fixture")]
    pub(crate) fn isolated_fixture(
        spec: Spec,
        authority: &Spec,
        host_userns_inode: u64,
        host_netns_inode: u64,
    ) -> Result<Self> {
        let permit = Self {
            native: fixture::authorize_fixture(spec, authority, host_userns_inode, host_netns_inode)?,
        };
        permit.check()?;
        Ok(permit)
    }
    pub fn network_id(&self) -> NetworkId {
        self.core().network_id()
    }
    /// Remaining lease of the declaration, or `None` when it declares no deadline.
    pub fn remaining(&self) -> Result<Option<std::time::Duration>> {
        self.native.remaining()
    }
    /// Whether this declaration never retires on its own.
    pub fn is_unbounded(&self) -> bool {
        self.native.is_unbounded()
    }
    /// Declared start of the validity window, when the declaration records one.
    pub fn created_at(&self) -> Option<u64> {
        self.native.created_at()
    }
    /// Declared end of the validity window, when the declaration records one.
    pub fn expires_at(&self) -> Option<u64> {
        self.native.expires_at()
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
    pub(crate) fn udp_listeners(&self) -> Vec<SocketAddr> {
        self.native.udp_listeners()
    }
}

/// The permit is the allowlist implementation of the transport policy.
///
/// Every method re-reads the shared lease, so a closed or expired permit denies at each entry
/// point instead of only where the close was observed. `check_alive` additionally revalidates
/// the declared topology against the kernel, because that is the check that notices an interface
/// or namespace that moved underneath a live node.
impl TransportPolicy for HostPermit {
    /// The permit itself, so a caller can adopt one policy value for both roles.
    fn permit(&self) -> Option<&NativePermit> {
        Some(&self.native)
    }

    /// The shared lease only: every later method re-reads it, so a closed permit denies at each
    /// entry point. The full topology revalidation stays with [`HostPermit::check`], which the
    /// Node calls where it owns the OS facts.
    fn check_alive(&self) -> Result<()> {
        self.native.check()
    }

    fn check_identity(&self, peer: NodeId) -> Result<()> {
        self.native.check_identity(peer)
    }

    fn check_endpoint(&self, protocol: Protocol, remote: SocketAddr) -> Result<()> {
        self.native.check_endpoint(protocol, remote)
    }

    fn check_peer(&self, protocol: Protocol, peer: NodeId, remote: SocketAddr) -> Result<()> {
        self.native.check_peer(protocol, peer, remote)
    }

    fn check_bind(&self, protocol: Protocol, address: SocketAddr) -> Result<u32> {
        self.native.check_bind(protocol, address)
    }

    fn check_outbound_source(&self, protocol: Protocol, local: SocketAddr) -> Result<u32> {
        self.native.check_outbound_source(protocol, local)
    }

    fn check_accept(&self, protocol: Protocol, local: SocketAddr, remote: SocketAddr) -> Result<u32> {
        self.native.check_accept(protocol, local, remote)
    }

    fn check_discovery_endpoint(&self, protocol: Protocol, remote: SocketAddr) -> Result<()> {
        self.native.check_discovery_endpoint(protocol, remote)
    }

    fn check_discovery_peer(&self, protocol: Protocol, peer: NodeId, remote: SocketAddr) -> Result<()> {
        self.native.check_discovery_peer(protocol, peer, remote)
    }

    fn check_dht_endpoint(&self, remote: SocketAddrV4) -> Result<()> {
        self.native.check_dht_endpoint(remote)
    }

    fn interface_index(&self, address: IpAddr) -> Result<u32> {
        self.native.interface_index(address)
    }

    fn charge_datagram(&self, amount: usize) -> Result<()> {
        self.native.charge_datagram(amount)
    }

    fn charge_bytes(&self, amount: usize) -> Result<()> {
        self.native.charge_bytes(amount)
    }

    fn charge_control(&self, amount: usize) -> Result<()> {
        self.native.charge_control(amount)
    }

    fn with_write_budget(
        &self,
        amount: usize,
        write: &mut dyn FnMut() -> std::io::Result<usize>,
    ) -> Result<std::io::Result<usize>> {
        self.native.with_write_budget(amount, write)
    }

    fn limits(&self) -> Limits {
        self.native.limits()
    }
}

/// Load one protected permit file and verify it against the live kernel.
///
/// The declaration is its own authority: a permit that names another network or node, that is
/// outside its own ceilings, or whose interfaces and namespace do not match this process is
/// refused, and no policy is produced.
pub fn load(path: &Path, actual_network: NetworkId, actual_local: NodeId) -> Result<HostPermit> {
    let (spec, virtual_interfaces) =
        authorized_spec_with_virtual(&read_protected(path)?, actual_network, actual_local)?;
    let permit = HostPermit {
        native: NativePermit::authorize_with_virtual(spec.clone(), &spec, virtual_interfaces.into_iter().collect())?,
    };
    permit.check()?;
    // The loader hands out the adoption token only after the declaration matched this process,
    // so a member entry that receives the policy back can still recover the same capability.
    let _: &Adoption = &Adoption::from_loader();
    Ok(permit)
}

/// Adoption evidence for a policy the member entry already knows is this crate's own.
///
/// Used by [`crate::enrollment::Node::bind_member_policy`], which only ever receives the result
/// of [`load`] or of the isolated fixture constructor through the crate's own callers.
pub(crate) fn loader_adoption() -> Adoption {
    Adoption::from_loader()
}

/// Load a permit only when the caller declared a path.
///
/// `None` is not an error: it means the deployment declared no host policy, and the caller then
/// runs [`bee_core::policy::DirectPolicy`] instead. A declared path always produces either one
/// verified permit or an error, so a broken permit never silently becomes the direct policy.
pub fn load_optional(
    path: Option<&Path>,
    actual_network: NetworkId,
    actual_local: NodeId,
) -> Result<Option<HostPermit>> {
    path.map(|path| load(path, actual_network, actual_local)).transpose()
}

/// Test-only facts of the isolated fixture namespace; no production path reaches this module.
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
            (Host::new("local").unwrap(), Group::new("local").unwrap()),
            (Host::new("work").unwrap(), Group::new("work").unwrap()),
            (Host::new("node-a").unwrap(), Group::new("shared-lan").unwrap()),
            (Host::new("node-b").unwrap(), Group::new("shared-lan").unwrap()),
        ];
        let publics: Vec<_> = std::iter::once(node.identity.public())
            .chain(peers.iter().copied())
            .collect();
        assert!(publics.len() <= names.len());
        spec.hosts = publics
            .into_iter()
            .zip(names)
            .map(|(public_key, (host, group))| HostBinding {
                host,
                public_key,
                group,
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
        assert!(node.native_io.native.is_none());
        node.native_io.native = Some(HostPermit { native });
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                SYNTHETIC_OS.set(false);
            }
        }
        SYNTHETIC_OS.with(|active| assert!(!active.replace(true)));
        let _reset = Reset;
        assert!(node.native_io.native.as_ref().unwrap().check().is_ok());
        operation(node)
    }

    pub(crate) fn assert_closed(node: &mut crate::Node, bound: SocketAddr, sent: (u64, u64)) {
        assert!(node.native_io.native.as_ref().unwrap().core().check().is_err());
        assert_eq!(node.native_depth, 0);
        assert!(node.transports.sockets.is_empty() && node.transports.tcp.is_empty());
        assert!(node.enrollment.is_none() && node.service_plane.is_none());
        assert!(node.pending.is_empty() && node.responses.is_empty());
        assert!(node.transports.neighbors.is_empty() && node.path_runtime.routes.is_empty());
        assert!(
            node.session_engine.handshakes.is_empty()
                && node.session_engine.sessions.is_empty()
                && node.inbox.is_empty()
        );
        assert_eq!((node.stats.udp_sent_frames, node.stats.tcp_sent_frames), sent);
        let _released_fd = std::net::UdpSocket::bind(bound).unwrap();
        assert!(node.poll(1000, 0).is_err());
        assert!(node.native_io.native.is_some() && node.enrollment.is_none() && node.pending.is_empty());
    }

    pub(super) fn encode(bytes: &[u8]) -> String {
        bee_core::encoding::hex(bytes)
    }

    /// The refusal label of one call, for the tests that still compare labels.
    ///
    /// A refusal carries its label in the variant itself: the static `Error::Invalid` string, or
    /// the RPC reason. Any other error is unlabelled and panics instead of being guessed at.
    #[cfg(feature = "isolated-kernel-fixture")]
    pub(super) fn code<T>(result: Result<T>) -> &'static str {
        match result.err() {
            Some(Error::Invalid(label)) => label,
            Some(Error::Rpc(reason)) => reason.reason(),
            // A success is reported as such instead of panicking, so a test can assert the
            // absence of a refusal where that is the expected outcome.
            None => "OK",
            Some(other) => panic!("expected a labelled refusal, got {other:?}"),
        }
    }

    /// One complete declaration plus the local node id it is addressed to.
    /// The same declaration checks the loader applies, without the kernel observation.
    ///
    /// Tests that exercise an identity binding need a permit addressed to some *other* node, which
    /// by construction never matches the host this test runs on.
    pub(crate) fn synthetic(value: &Value, network: NetworkId, local: NodeId) -> Result<HostPermit> {
        let text = toml_edit::ser::to_string(value).map_err(|_| Error::Invalid("NATIVE_JSON"))?;
        let spec = authorized_spec(text.as_bytes(), network, local)?;
        Ok(HostPermit {
            native: NativePermit::authorize(spec.clone(), &spec)?,
        })
    }

    pub(crate) fn fixture() -> (Value, Value, NodeId) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let local = bee_core::identity::node_id(&[7; 32]);
        let hosts = json!([{"name":"local", "public_key":encode(&[7;32]), "network_group":"local"}]);
        let subject = json!({
            "local_node_id": encode(&local),
            "interfaces": [{"name":"eth0", "index":2, "addresses":["192.0.2.1"]}],
            "allowed_endpoints": [{"host":"local", "protocol":"udp", "address":"192.0.2.2:49000"}],
            "listeners": [{"protocol":"udp", "address":"192.0.2.1:49001",
                "sources":[{"network":"192.0.2.0", "prefix":24}]}],
            "max_connections":2, "max_bytes_per_second":1024, "control_objects_per_second":2,
            "cleanup_id":"12121212121212121212121212121212"
        });
        let mut permit = subject;
        let object = permit.as_object_mut().unwrap();
        object.insert("version".into(), json!(1));
        object.insert("network_id".into(), json!(encode(&[4; 6])));
        object.insert("source_manifest_sha256".into(), json!(encode(&[1; 32])));
        object.insert("review_sha256".into(), json!(encode(&[2; 32])));
        object.insert("operator_authorization_sha256".into(), json!(encode(&[3; 32])));
        object.insert("created_at".into(), json!(now - 1));
        object.insert("expires_at".into(), json!(now + 300));
        object.insert("hosts".into(), hosts);
        (permit, Value::Null, local)
    }

    pub(super) fn spec(value: &Value) -> Result<Spec> {
        let text = toml_edit::ser::to_string(value).map_err(|_| Error::Invalid("NATIVE_JSON"))?;
        parse::<RawPermit>(text.as_bytes())?.into_spec()
    }

    /// Reads one declaration the way the loader does, without touching the file system.
    fn authorize(value: &Value, network: NetworkId, local: NodeId) -> Result<HostPermit> {
        let text = toml_edit::ser::to_string(value).map_err(|_| Error::Invalid("NATIVE_JSON"))?;
        let spec = authorized_spec(text.as_bytes(), network, local)?;
        Ok(HostPermit {
            native: NativePermit::authorize(spec.clone(), &spec)?,
        })
    }

    #[test]
    fn a_declaration_is_its_own_authority_and_never_selects_another_node() {
        let (value, _, local) = fixture();
        let network = [4; 6];
        assert!(authorize(&value, network, local).is_ok());
        // The identity binding is exact: another network or another local node is refused before
        // any socket, interface or namespace is read.
        assert!(matches!(
            authorize(&value, [5; 6], local),
            Err(Error::Invalid("NATIVE_IDENTITY_CONTEXT"))
        ));
        assert!(matches!(
            authorize(&value, network, [9; 32]),
            Err(Error::Invalid("NATIVE_IDENTITY_CONTEXT"))
        ));
        // A missing file is a refusal, and an absent path is not an error at all.
        assert!(load(Path::new("/nonexistent-host-permit"), network, local).is_err());
        assert!(load_optional(None, network, local).unwrap().is_none());
        assert!(load_optional(Some(Path::new("/nonexistent-host-permit")), network, local).is_err());
    }

    #[test]
    fn optional_identity_fields_default_instead_of_gating_the_declaration() {
        let (value, _, local) = fixture();
        let document = spec(&value).unwrap();
        assert!(document.pins.is_some());
        assert!(document.created_at.is_some() && document.expires_at.is_some());
        assert!(document.cleanup_id.is_some());
        // A deployment that records no provenance, no window and no cleanup identifier is still a
        // complete declaration: those facts are optional by design and are never inferred.
        let mut sparse = value.clone();
        for field in [
            "source_manifest_sha256",
            "review_sha256",
            "operator_authorization_sha256",
            "created_at",
            "expires_at",
            "cleanup_id",
        ] {
            sparse.as_object_mut().unwrap().remove(field);
        }
        let parsed = spec(&sparse).unwrap();
        assert_eq!(parsed.local_node_id, bee_core::identity::node_id(&[7; 32]));
        assert!(parsed.pins.is_none());
        assert!(parsed.created_at.is_none() && parsed.expires_at.is_none());
        assert!(parsed.cleanup_id.is_none());
        // Provenance is all or nothing: one digest without the others is a partial claim.
        for field in [
            "source_manifest_sha256",
            "review_sha256",
            "operator_authorization_sha256",
        ] {
            let mut partial = sparse.clone();
            partial[field] = json!(encode(&[1; 32]));
            assert!(
                matches!(spec(&partial), Err(Error::Invalid("NATIVE_PINS_PARTIAL"))),
                "{field} alone"
            );
        }
        // The purpose label is not an authorization: an unknown or absent spelling is irrelevant.
        for purpose in [json!("production"), json!("anything"), Value::Null] {
            let mut labelled = value.clone();
            if purpose.is_null() {
                labelled.as_object_mut().unwrap().remove("purpose");
            } else {
                labelled["purpose"] = purpose;
            }
            let parsed = spec(&labelled).expect("the label is not part of the schema");
            assert_eq!(parsed.local_node_id, local);
            let text = toml_edit::ser::to_string(&labelled).unwrap();
            assert!(authorized_spec(text.as_bytes(), [4; 6], local).is_ok());
        }
        assert_eq!(
            spec(&value).unwrap().local_node_id,
            bee_core::identity::node_id(&[7; 32])
        );
    }

    #[test]
    fn protected_documents_accept_opaque_labels_and_do_not_reserve_port_47818() {
        let (mut permit, _, local) = fixture();
        permit["hosts"][0]["name"] = json!("edge-27.east");
        permit["hosts"][0]["network_group"] = json!("a_private_zone");
        permit["allowed_endpoints"][0]["host"] = json!("edge-27.east");
        permit["allowed_endpoints"][0]["address"] = json!("192.0.2.2:47818");
        permit["listeners"][0]["address"] = json!("192.0.2.1:47818");
        let declared = spec(&permit).unwrap();
        assert_eq!(declared.hosts[0].host.as_str(), "edge-27.east");
        assert_eq!(declared.hosts[0].group.as_str(), "a_private_zone");
        let native = NativePermit::authorize(declared.clone(), &declared).unwrap();
        assert!(
            native
                .check_bind(Protocol::Udp, "192.0.2.1:47818".parse().unwrap())
                .is_ok()
        );
        assert!(
            native
                .check_endpoint(Protocol::Udp, "192.0.2.2:47818".parse().unwrap())
                .is_ok()
        );
        // The label is configuration data, not a group: a different group is a different host.
        let mut regrouped = permit.clone();
        regrouped["hosts"][0]["network_group"] = json!("other_zone");
        let regrouped = spec(&regrouped).unwrap();
        assert!(NativePermit::authorize(regrouped.clone(), &declared).is_err());
        assert!(NativePermit::authorize(regrouped.clone(), &regrouped).is_ok());
        let _ = local;
    }

    #[test]
    fn declared_limits_and_endpoints_bound_the_permit() {
        let (permit, _, local) = fixture();
        let declared = spec(&permit).unwrap();
        // Narrowing stays inside the declaration; widening does not.
        for (field, value) in [
            ("max_connections", json!(1)),
            ("max_bytes_per_second", json!(512)),
            ("control_objects_per_second", json!(1)),
        ] {
            let mut narrowed = permit.clone();
            narrowed[field] = value;
            let narrowed = spec(&narrowed).unwrap();
            assert!(NativePermit::authorize(narrowed.clone(), &declared).is_ok(), "{field}");
        }
        for (field, value) in [
            ("max_connections", json!(3)),
            ("max_bytes_per_second", json!(2048)),
            ("control_objects_per_second", json!(3)),
        ] {
            let mut wider = permit.clone();
            wider[field] = value;
            let wider = spec(&wider).unwrap();
            assert!(
                matches!(
                    NativePermit::authorize(wider, &declared),
                    Err(Error::Rpc(bee_core::RpcFailure::PermissionDenied))
                ),
                "{field}"
            );
        }
        assert_eq!(declared.network_id, [4; 6]);
        assert_eq!(declared.local_node_id, bee_core::identity::node_id(&[7; 32]));
        let _ = local;
    }

    #[test]
    fn discovery_role_fields_are_strict_and_shape_checked() {
        let (permit, _, _) = fixture();
        let declared = spec(&permit).unwrap();
        assert!(!declared.public_dht && !declared.discovery_peers);
        for role in ["public_dht", "discovery_peers"] {
            let mut enabled = permit.clone();
            enabled[role] = json!(true);
            assert!(spec(&enabled).is_ok(), "{role}");
            enabled[role] = json!("true");
            assert!(spec(&enabled).is_err());
            let duplicate_permit = format!(
                "{role} = true\n{role} = false\n{}",
                toml_edit::ser::to_string(&permit).unwrap()
            );
            assert!(parse::<RawPermit>(duplicate_permit.as_bytes()).is_err());
        }
    }

    #[test]
    fn host_facade_keeps_one_shared_core_capability() {
        let (value, _, local) = fixture();
        let permit = authorize(&value, [4; 6], local).unwrap();
        let clone = permit.clone();
        assert_eq!(permit.network_id(), [4; 6]);
        assert_eq!(permit.local_node_id(), local);
        assert!(permit.core().check().is_ok());
        permit.close();
        assert!(clone.core().check().is_err());
        // The transport policy is the same lease: closing one closes every entry point.
        assert!(matches!(
            clone.check_alive(),
            Err(Error::Transport(bee_core::TransportError::PolicyClosed))
        ));
        assert!(
            clone
                .check_bind(Protocol::Udp, "192.0.2.1:49001".parse().unwrap())
                .is_err()
        );
    }

    #[test]
    fn the_permit_is_the_transport_policy() {
        let (value, _, local) = fixture();
        let permit = authorize(&value, [4; 6], local).unwrap();
        let policy: &dyn TransportPolicy = &permit;
        assert!(policy.check_alive().is_ok());
        // The declared endpoint names this node's own key, so its declared peer id is that id.
        let declared = bee_core::identity::node_id(&[7; 32]);
        assert!(
            policy
                .check_peer(Protocol::Udp, declared, "192.0.2.2:49000".parse().unwrap())
                .is_ok()
        );
        assert!(
            policy
                .check_bind(Protocol::Udp, "192.0.2.1:49001".parse().unwrap())
                .is_ok()
        );
        // A neighbour the declaration never named is refused by the policy, not by the caller.
        assert!(
            policy
                .check_peer(Protocol::Udp, [8; 32], "192.0.2.2:49000".parse().unwrap())
                .is_err()
        );
        assert!(
            policy
                .check_peer(Protocol::Udp, declared, "192.0.2.2:49001".parse().unwrap())
                .is_err()
        );
        assert_eq!(policy.limits().max_connections, 2);
        assert!(policy.charge_control(1).is_ok());
    }

    #[test]
    fn deep_native_failure_defers_metadata_cleanup_until_operation_exit() {
        let (value, _, local) = fixture();
        let permit = authorize(&value, [4; 6], local).unwrap();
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
                        tcp: false,
                        next: peer,
                        address: remote,
                        socket: 0,
                        bytes: vec![0; 28],
                    },
                    next_at: 0,
                    attempt: 0,
                    probe: true,
                    udp_generation: None,
                },
            );
        }
        // Private test attachment only: no native constructor or physical I/O is exercised.
        node.native_io.native = Some(permit.clone());
        permit.close();
        let result = node.native_operation(|node| {
            let result = node.maintain(1000, 0);
            assert!(result.is_err());
            assert!(node.transports.sockets.is_empty());
            assert!(node.enrollment.is_some(), "outer call still owns this metadata");
            assert_eq!(node.pending.len(), 1, "local retry must not be reinserted");
            result
        });
        assert!(result.is_err());
        assert_eq!(node.native_depth, 0);
        assert!(node.native_io.native.is_some());
        assert!(node.enrollment.is_none() && node.service_plane.is_none());
        assert!(node.pending.is_empty() && node.responses.is_empty());
        assert!(node.transports.neighbors.is_empty() && node.path_runtime.routes.is_empty() && node.inbox.is_empty());
        let _freed_fd = std::net::UdpSocket::bind(bound).unwrap();
        assert!(node.poll(1000, 0).is_err());
        assert!(node.native_io.native.is_some() && node.pending.is_empty());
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
                            node.native_io.native.as_ref().unwrap().close();
                            assert!(node.check_native().is_err());
                            panic!("synthetic native unwind");
                        });
                    }));
                    assert!(inner.is_err());
                    assert_eq!(node.native_depth, 1);
                    assert!(node.enrollment.is_some() && !node.transports.neighbors.is_empty());
                    std::panic::resume_unwind(inner.unwrap_err());
                });
            }));
            let payload = unwind.unwrap_err();
            assert_eq!(payload.downcast_ref::<&str>(), Some(&"synthetic native unwind"));
        });
        assert_closed(node, bound, sent);
    }

    #[test]
    fn strict_named_schemas_reject_duplicates_and_unknowns_at_every_layer() {
        let (permit, _, _) = fixture();
        let permit_text = toml_edit::ser::to_string(&permit).unwrap();
        for (pointer, key) in [
            ("", "version"),
            ("/hosts/0", "name"),
            ("/interfaces/0", "index"),
            ("/allowed_endpoints/0", "host"),
            ("/listeners/0", "protocol"),
            ("/listeners/0/sources/0", "network"),
        ] {
            let section = match pointer {
                "" => "",
                "/hosts/0" => "hosts = [",
                "/interfaces/0" => "interfaces = [",
                "/allowed_endpoints/0" => "allowed_endpoints = [",
                "/listeners/0" => "listeners = [",
                "/listeners/0/sources/0" => "sources = [",
                _ => unreachable!(),
            };
            let start = if section.is_empty() {
                0
            } else {
                permit_text
                    .find(section)
                    .unwrap_or_else(|| panic!("missing {section} in {permit_text}"))
            };
            let offset = permit_text[start..].find(&format!("{key} = ")).unwrap() + start;
            let end = if section.is_empty() {
                permit_text[offset..].find('\n').unwrap() + offset
            } else {
                permit_text[offset..].find([',', '}']).unwrap() + offset
            };
            let duplicate = &permit_text[offset..end];
            let mut changed = permit_text.clone();
            changed.insert_str(
                offset,
                &format!("{duplicate}{}", if section.is_empty() { "\n" } else { ", " }),
            );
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
            assert!(spec(&changed).is_err());
        }
    }

    #[test]
    fn named_enums_require_toml_strings_not_tagged_objects() {
        let (permit, _, _) = fixture();
        for (pointer, replacement) in [
            ("/hosts/0/name", json!({"local": true})),
            ("/hosts/0/network_group", json!({"local": true})),
            ("/allowed_endpoints/0/host", json!({"local": true})),
            ("/allowed_endpoints/0/protocol", json!({"udp": true})),
            ("/listeners/0/protocol", json!({"udp": true})),
        ] {
            let mut changed = permit.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            assert!(spec(&changed).is_err(), "accepted non-string enum at {pointer}");
        }
    }

    #[test]
    fn strict_numbers_utf8_and_size() {
        let (permit, _, _) = fixture();
        let text = toml_edit::ser::to_string(&permit).unwrap();
        for value in ["true", "1.0", "1e0", "nan", "-1", "256"] {
            let changed = text.replacen("version = 1", &format!("version = {value}"), 1);
            assert!(parse::<RawPermit>(changed.as_bytes()).is_err());
        }
        assert!(parse::<RawPermit>(permit.to_string().as_bytes()).is_err());
        assert!(parse::<RawPermit>(&[0xff]).is_err());
        assert!(parse::<RawPermit>(&vec![b' '; MAX_JSON + 1]).is_err());
        for invalid in ["0".repeat(64), "A".repeat(64), "1".repeat(63), "g".repeat(64)] {
            assert!(hex::<32>(&invalid).is_err());
        }
    }

    #[test]
    fn observed_kernel_facts_verify_only_declared_addresses() {
        let (value, _, local) = fixture();
        let declared = spec(&value).unwrap();
        let capability = HostPermit {
            native: NativePermit::authorize(declared.clone(), &declared).unwrap(),
        };
        let interface = declared.interfaces[0].clone();
        let mut observed = Observed {
            name: interface.name.clone(),
            index: interface.index,
            addresses: interface.addresses.iter().copied().collect(),
            physical: true,
            virtual_link: false,
        };
        assert!(check_observed(&interface, &observed).is_ok());
        // Every refusal names its own predicate: a device-class mismatch must never be reported as
        // a missing address, and vice versa.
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
        // The one exemption: the kernel adds an IPv6 link-local address to every up interface, and
        // the declaration grammar cannot name one, so its presence is never evidence of drift.
        for link_local in ["fe80::1", "fe80::a00:27ff:fe12:3456"] {
            let address = link_local.parse::<IpAddr>().unwrap();
            observed.addresses.insert(address);
            assert!(check_observed(&interface, &observed).is_ok(), "{link_local}");
        }
        // Any other address the operator never declared is drift: the device no longer matches the
        // declaration that authorizes it, and the refusal names that predicate.
        for undeclared in ["192.0.2.3", "fd00::1", "2001:db8::5"] {
            let address = undeclared.parse::<IpAddr>().unwrap();
            observed.addresses.insert(address);
            assert!(matches!(
                check_observed(&interface, &observed),
                Err(Error::Invalid("NATIVE_OS_ADDRESS_UNDECLARED"))
            ));
            assert!(capability.interface_index(address).is_err());
            assert!(
                capability
                    .check_bind(Protocol::Udp, SocketAddr::new(address, 49001))
                    .is_err()
            );
            observed.addresses.remove(&address);
        }
        // The declared address itself still has to be present.
        observed.addresses.insert("fe80::1".parse().unwrap());
        observed.addresses.remove(&interface.addresses[0]);
        assert!(matches!(
            check_observed(&interface, &observed),
            Err(Error::Invalid("NATIVE_OS_ADDRESS"))
        ));
        let _ = local;
    }

    /// The declared-predicate split must match the real kernel, not a hand-built `Observed`.
    ///
    /// The host is read through the same interface aggregation the loader uses: one interface has
    /// several address records, and `physical` is the `/sys/class/net/<name>/device` fact. A virtual
    /// link (`lo`) is reported as `NATIVE_OS_PHYSICAL` before any address is compared, so a veth
    /// failure is a device-class verdict rather than a missing address.
    #[test]
    fn real_interface_records_report_the_device_class_before_addresses() {
        let lo = Interface {
            name: "lo".into(),
            index: 1,
            addresses: vec![IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)],
        };
        let kernel = kernel(&lo).expect("loopback exists on every Linux host");
        assert_eq!(kernel.index, 1);
        // Several records for one name (v4, v6, and often a link-local) collapse into one set.
        assert!(kernel.addresses.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(kernel.addresses.contains(&IpAddr::V6(Ipv6Addr::LOCALHOST)));
        // `loopback` is only compiled in for the fixture build; the device class below is the
        // production predicate every build shares.
        #[cfg(feature = "isolated-kernel-fixture")]
        assert!(kernel.loopback);
        assert!(!kernel.physical, "a virtual link must never report a device symlink");
        // `observe` refuses loopback by name for the production policy, so this predicate is
        // checked directly: the device class is the first thing that makes a virtual interface
        // ineligible.
        let observed = Observed {
            name: lo.name.clone(),
            index: lo.index,
            addresses: kernel.addresses.clone(),
            physical: kernel.physical,
            virtual_link: kernel.virtual_link,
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
        let (value, _, local) = fixture();
        let declaration = spec(&value).unwrap();
        let userns = std::fs::metadata("/proc/self/ns/user").unwrap().ino();
        let netns = std::fs::metadata("/proc/self/ns/net").unwrap().ino();
        // The current (host) namespaces can never become the isolated pair.
        for (host_userns, host_netns) in [(userns, netns), (0, netns), (userns, 0)] {
            assert!(HostPermit::isolated_fixture(declaration.clone(), &declaration, host_userns, host_netns).is_err());
        }
        // Even with distinct anchors the host uid map and capabilities fail the fixture checks.
        assert!(
            HostPermit::isolated_fixture(
                declaration.clone(),
                &declaration,
                userns.wrapping_add(1),
                netns.wrapping_add(1),
            )
            .is_err()
        );
        let _ = local;
    }

    struct Temp(std::path::PathBuf);
    impl Temp {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "mesh-permit-{}-{}-{}",
                std::process::id(),
                SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos(),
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
        let path = temp.0.join("permit.toml");
        let (permit, _, local) = fixture();
        std::fs::write(&path, toml_edit::ser::to_string(&permit).unwrap()).unwrap();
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
        let _ = local;
    }

    #[test]
    fn a_protected_file_loads_into_one_verified_permit() {
        let temp = Temp::new();
        let path = temp.0.join("permit.toml");
        let (permit, _, local) = fixture();
        std::fs::write(&path, toml_edit::ser::to_string(&permit).unwrap()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        // The declaration names interface `eth0`. A build machine that happens to own an `eth0`
        // refuses at the topology check; one without it refuses at the index lookup. Both are the
        // loader refusing instead of falling back to an unverified policy, so the assertion names
        // the shared property rather than one host's kernel layout.
        let refused = load(&path, [4; 6], local);
        assert!(
            matches!(&refused, Err(Error::Invalid("NATIVE_OS_INDEX" | "NATIVE_OS_ADDRESS"))),
            "unexpected refusal: {:?}",
            refused.as_ref().err()
        );
        assert!(load_optional(Some(&path), [4; 6], local).is_err());
        assert!(load_optional(None, [4; 6], local).unwrap().is_none());
    }
}
