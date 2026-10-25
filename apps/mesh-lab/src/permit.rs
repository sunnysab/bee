//! Fixed-build native permit loader. This module performs no network I/O.
use mesh_core::native::{
    Endpoint, Group, Host, HostBinding, Interface, Limits, Listener, NativePermit, Pins, Protocol,
    Source, Spec,
};
use mesh_core::{Error, NetworkId, NodeId, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::ffi::{CStr, CString};
use std::fs::OpenOptions;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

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
    Work,
    Archlinux30,
    Archlinux31,
}
impl TryFrom<String> for RawHostName {
    type Error = &'static str;
    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        match value.as_str() {
            "local" => Ok(Self::Local),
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
    Work,
    ArchlinuxLan,
}
impl TryFrom<String> for RawGroup {
    type Error = &'static str;
    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        match value.as_str() {
            "local" => Ok(Self::Local),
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
struct Expected {
    pins: Pins,
    authorization: &'static str,
}
impl Expected {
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
        document: Option<&'static str>,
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
fn check_observed(interface: &Interface, observed: &Observed) -> Result<()> {
    require(
        interface.name == observed.name
            && interface.index == observed.index
            && observed.physical
            && interface
                .addresses
                .iter()
                .all(|address| observed.addresses.contains(address)),
        "NATIVE_OS_INTERFACE",
    )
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
    // The name is already core-validated; the stricter path rule also excludes dot components.
    require(
        !interface.name.is_empty()
            && interface.name != "lo"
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
    while !cursor.is_null() {
        // SAFETY: all nodes, names and sockaddr pointers belong to the live getifaddrs list;
        // family is checked before casting and no pointer escapes this loop.
        unsafe {
            let entry = &*cursor;
            if !entry.ifa_name.is_null() && CStr::from_ptr(entry.ifa_name) == name.as_c_str() {
                physical_flags &=
                    entry.ifa_flags & (libc::IFF_LOOPBACK | libc::IFF_POINTOPOINT) as u32 == 0;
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
    Ok(Observed {
        name: interface.name.clone(),
        index,
        addresses,
        physical,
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
    /// Revalidates the shared lease and all declared current physical interface facts.
    pub fn check(&self) -> Result<()> {
        let result = (|| {
            self.native.check()?;
            for interface in self.native.interfaces() {
                check_observed(interface, &observe(interface)?)?;
            }
            Ok(())
        })();
        if result.is_err() {
            self.native.close();
        }
        result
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
        assert!(node.sockets.is_empty() && node.tls.is_empty());
        assert!(node.enrollment.is_none() && node.service_plane.is_none());
        assert!(node.pending.is_empty() && node.responses.is_empty());
        assert!(node.neighbors.is_empty() && node.routes.is_empty());
        assert!(node.handshakes.is_empty() && node.sessions.is_empty() && node.inbox.is_empty());
        assert_eq!(
            (node.stats.udp_sent_frames, node.stats.tls_sent_frames),
            sent
        );
        let _released_fd = std::net::UdpSocket::bind(bound).unwrap();
        assert!(node.poll(1000, 0).is_err());
        assert!(node.native.is_some() && node.enrollment.is_none() && node.pending.is_empty());
    }

    fn encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
    fn fixture() -> (Value, Value, NodeId) {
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
    fn expected(auth: &Value) -> Expected {
        let document = Box::leak(auth.to_string().into_boxed_str());
        Expected::from_build_values(
            Some(&encode(&[1; 32])),
            Some(&encode(&[2; 32])),
            Some(&encode(&Sha256::digest(document.as_bytes()))),
            Some(document),
        )
        .unwrap()
    }
    fn spec(value: &Value) -> Result<Spec> {
        parse::<RawPermit>(value.to_string().as_bytes())?.into_spec()
    }
    fn mint(value: &Value, authority: &Spec) -> Result<NativePermit> {
        NativePermit::authorize(spec(value)?, authority)
    }
    #[test]
    fn authority_and_subsets_are_bound() {
        let (permit, auth, local) = fixture();
        let expected = expected(&auth);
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
    fn host_facade_keeps_one_shared_core_capability() {
        let (value, auth, local) = fixture();
        let authority = expected(&auth).authority([4; 32], local).unwrap();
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
        let authority = expected(&auth).authority([4; 32], local).unwrap();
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
        let sent = (node.stats.udp_sent_frames, node.stats.tls_sent_frames);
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
        assert!(expected(&changed).authority([4; 32], local).is_err());
        let mut duplicate = auth.clone();
        let subject = duplicate["subjects"][0].clone();
        duplicate["subjects"].as_array_mut().unwrap().push(subject);
        assert!(expected(&duplicate).authority([4; 32], local).is_err());
        let mut bad_source = auth;
        bad_source["source_manifest_sha256"] = json!(encode(&[9; 32]));
        assert!(expected(&bad_source).authority([4; 32], local).is_err());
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
        let document = Box::leak(auth.to_string().into_boxed_str());
        let source = encode(&[1; 32]);
        let review = encode(&[2; 32]);
        let hash = encode(&Sha256::digest(document.as_bytes()));
        assert!(
            Expected::from_build_values(Some(&source), Some(&review), Some(&hash), Some(document))
                .is_ok()
        );
        for pins in [
            (None, Some(review.as_str()), Some(hash.as_str())),
            (Some(source.as_str()), None, Some(hash.as_str())),
            (Some(source.as_str()), Some(review.as_str()), None),
        ] {
            assert!(Expected::from_build_values(pins.0, pins.1, pins.2, Some(document)).is_err());
        }
        assert!(
            Expected::from_build_values(Some(&source), Some(&review), Some(&hash), None).is_err()
        );
        assert!(
            Expected::from_build_values(
                Some(&source),
                Some(&review),
                Some(&source),
                Some(document)
            )
            .is_err()
        );
        let oversized = Box::leak(" ".repeat(MAX_JSON + 1).into_boxed_str());
        assert!(
            Expected::from_build_values(Some(&source), Some(&review), Some(&hash), Some(oversized))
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
        let authority = expected(&auth).authority([4; 32], local).unwrap();
        let capability = mint(&permit, &authority).unwrap();
        let interface = spec(&permit).unwrap().interfaces.remove(0);
        let mut observed = Observed {
            name: interface.name.clone(),
            index: interface.index,
            addresses: interface.addresses.iter().copied().collect(),
            physical: true,
        };
        assert!(check_observed(&interface, &observed).is_ok());
        observed.physical = false;
        assert!(check_observed(&interface, &observed).is_err());
        observed.physical = true;
        observed.index += 1;
        assert!(check_observed(&interface, &observed).is_err());
        observed.index = interface.index;
        observed.name = "tun0".into();
        assert!(check_observed(&interface, &observed).is_err());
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
        assert!(check_observed(&interface, &observed).is_err());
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
}
