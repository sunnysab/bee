//! Authorized isolated Native mapping cases. These are never ordinary test-suite passes.
use super::Scratch;
use crate::{
    Node,
    native::mapping::Factory,
    permit::{HostPermit, fixture_build_authority},
};
use mesh_core::{
    Error, Result,
    identity::{Identity, network_id},
    management::{
        Action, AddMember, ClaimKind, Claims, DhtMode, Op, PERMANENT, PoolKind, ReserveAddress,
        SetConnectivityPolicy, SetIpPool,
    },
    membership::{Ticket, TicketClaims},
    native::{
        Endpoint, Group, Host, HostBinding, Interface, Limits, Listener, MappingProtocol, Protocol,
        Source, Spec,
    },
};
use portmapper::{
    Client,
    controlled::{self, Factory as _, NatPmpRequestView, PcpRequestView},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MESH: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 1), 47817);
const EXTERNAL: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 2), 47817);
const GATEWAY: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 3), 5351);

fn wall() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid("MAPPING_FIXTURE_CLOCK"))?
        .as_secs())
}
fn anchor(name: &str) -> Result<u64> {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|v| *v != 0)
        .ok_or(Error::Invalid("MAPPING_FIXTURE_ANCHOR"))
}
fn socket_cookie(socket: &UdpSocket) -> Result<u64> {
    let mut value = 0u64;
    let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
    // SAFETY: value and len are correctly sized writable objects for this live socket.
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NETNS_COOKIE,
            std::ptr::from_mut(&mut value).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    if len as usize != std::mem::size_of::<u64>() || value == 0 {
        return Err(Error::Invalid("MAPPING_FIXTURE_COOKIE"));
    }
    Ok(value)
}

#[derive(Default)]
pub(super) struct WireFacts {
    pub(super) maps: usize,
    pub(super) deletes: usize,
    pub(super) map_queries: usize,
    pub(super) sources: BTreeSet<SocketAddr>,
    pub(super) error: Option<&'static str>,
}
pub(super) struct Gateway {
    stop: Arc<AtomicBool>,
    pub(super) facts: Arc<Mutex<WireFacts>>,
    task: Option<JoinHandle<()>>,
}
impl Gateway {
    pub(super) fn start(
        protocol: MappingProtocol,
        expires: u64,
        external: SocketAddrV4,
        granted: u32,
    ) -> Result<Self> {
        let socket = UdpSocket::bind(GATEWAY)?;
        socket.set_read_timeout(Some(Duration::from_millis(20)))?;
        let stop = Arc::new(AtomicBool::new(false));
        let facts = Arc::new(Mutex::new(WireFacts::default()));
        let (done, recorded) = (stop.clone(), facts.clone());
        let task = thread::spawn(move || {
            let mut buffer = [0u8; 256];
            let mut mapped = BTreeSet::new();
            while !done.load(Ordering::Acquire) {
                if !wall().is_ok_and(|now| now < expires) {
                    break;
                }
                let (n, peer) = match socket.recv_from(&mut buffer) {
                    Ok(value) => value,
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => {
                        recorded.lock().unwrap().error = Some("gateway receive");
                        break;
                    }
                };
                if peer.ip() != *MESH.ip() || peer.port() == 0 || peer.port() == MESH.port() {
                    recorded.lock().unwrap().error = Some("control source tuple");
                    break;
                }
                recorded.lock().unwrap().sources.insert(peer);
                let response = match protocol {
                    MappingProtocol::NatPmp => match controlled::nat_pmp_request(&buffer[..n]) {
                        Ok(NatPmpRequestView::ExternalAddress) => {
                            let mut bytes = vec![0u8; 12];
                            bytes[1] = 128;
                            bytes[4..8].copy_from_slice(&1u32.to_be_bytes());
                            bytes[8..12].copy_from_slice(&external.ip().octets());
                            if mapped.contains(&peer) {
                                recorded.lock().unwrap().map_queries += 1;
                            }
                            Some(bytes)
                        }
                        Ok(NatPmpRequestView::Map {
                            internal_port,
                            suggested_external_port,
                            lifetime,
                        }) if internal_port == MESH.port() => {
                            if lifetime == 0 {
                                if suggested_external_port != 0 {
                                    recorded.lock().unwrap().error = Some("PMP cleanup tuple");
                                    break;
                                }
                                recorded.lock().unwrap().deletes += 1;
                                None
                            } else {
                                mapped.insert(peer);
                                recorded.lock().unwrap().maps += 1;
                                let mut bytes = vec![0u8; 16];
                                bytes[1] = 129;
                                bytes[4..8].copy_from_slice(&1u32.to_be_bytes());
                                bytes[8..10].copy_from_slice(&MESH.port().to_be_bytes());
                                bytes[10..12].copy_from_slice(&external.port().to_be_bytes());
                                bytes[12..16].copy_from_slice(&lifetime.min(granted).to_be_bytes());
                                Some(bytes)
                            }
                        }
                        _ => {
                            recorded.lock().unwrap().error = Some("PMP request");
                            break;
                        }
                    },
                    MappingProtocol::Pcp => match controlled::pcp_request(&buffer[..n]) {
                        Ok(PcpRequestView::Announce { client_ip }) if client_ip == *MESH.ip() => {
                            let mut bytes = vec![0u8; 24];
                            bytes[0] = 2;
                            bytes[1] = 128;
                            bytes[8..12].copy_from_slice(&1u32.to_be_bytes());
                            Some(bytes)
                        }
                        Ok(PcpRequestView::Map {
                            client_ip,
                            internal_port,
                            lifetime,
                            suggested_external_port,
                            suggested_external_ip,
                            ..
                        }) if client_ip == *MESH.ip() && internal_port == MESH.port() => {
                            if lifetime == 0 {
                                if suggested_external_port != 0
                                    || !suggested_external_ip.is_unspecified()
                                {
                                    recorded.lock().unwrap().error = Some("PCP cleanup tuple");
                                    break;
                                }
                                recorded.lock().unwrap().deletes += 1;
                                None
                            } else {
                                mapped.insert(peer);
                                recorded.lock().unwrap().maps += 1;
                                let mut bytes = vec![0u8; 60];
                                bytes[0] = 2;
                                bytes[1] = 129;
                                bytes[4..8].copy_from_slice(&lifetime.min(granted).to_be_bytes());
                                bytes[8..12].copy_from_slice(&1u32.to_be_bytes());
                                bytes[24..44].copy_from_slice(&buffer[24..44]);
                                bytes[42..44].copy_from_slice(&external.port().to_be_bytes());
                                bytes[54..56].copy_from_slice(&[255, 255]);
                                bytes[56..60].copy_from_slice(&external.ip().octets());
                                Some(bytes)
                            }
                        }
                        _ => {
                            recorded.lock().unwrap().error = Some("PCP request");
                            break;
                        }
                    },
                    MappingProtocol::Upnp => unreachable!(),
                };
                // Never echo a nonce, Ticket or authorization into retained diagnostics.
                if let Some(bytes) = response {
                    if !wall().is_ok_and(|now| now < expires) {
                        break;
                    }
                    if socket.send_to(&bytes, peer).is_err() {
                        recorded.lock().unwrap().error = Some("gateway send");
                        break;
                    }
                }
            }
        });
        Ok(Self {
            stop,
            facts,
            task: Some(task),
        })
    }
    pub(super) fn join(&mut self) -> Result<()> {
        self.stop.store(true, Ordering::Release);
        if let Some(task) = self.task.take() {
            task.join()
                .map_err(|_| Error::Invalid("MAPPING_GATEWAY_JOIN"))?;
        }
        Ok(())
    }
}
impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.join();
    }
}

/// Facts the chain fixture reads after the observer and the querying node used the mapped tuple.
#[derive(Default)]
pub(super) struct ForwardFacts {
    /// Datagrams that arrived on the external tuple from a peer.
    pub(super) external: usize,
    /// Datagrams the internal tuple sent back through the mapping.
    pub(super) internal: usize,
    /// External peers that used the mapping, in arrival order.
    pub(super) sources: BTreeSet<SocketAddr>,
    pub(super) error: Option<&'static str>,
}

/// A one-peer-at-a-time NAT relay so a mapped external tuple really reaches the internal socket.
///
/// This is fixture plumbing, not a reachability proof: it only shows that the announced tuple the
/// mapping granted forwards to the Node's own bound mesh socket. The chain case talks to it from an
/// observer first and from the querying node second, so one remembered peer is enough.
pub(super) struct Forwarder {
    stop: Arc<AtomicBool>,
    facts: Arc<Mutex<ForwardFacts>>,
    task: Option<JoinHandle<()>>,
}

impl Forwarder {
    pub(super) fn start(
        external: SocketAddrV4,
        internal: SocketAddrV4,
        deadline: u64,
    ) -> Result<Self> {
        let socket = UdpSocket::bind(external)?;
        socket.set_read_timeout(Some(Duration::from_millis(20)))?;
        let stop = Arc::new(AtomicBool::new(false));
        let facts = Arc::new(Mutex::new(ForwardFacts::default()));
        let (done, recorded) = (Arc::clone(&stop), Arc::clone(&facts));
        let task = thread::spawn(move || {
            let mut buffer = [0u8; 2048];
            let mut client: Option<SocketAddr> = None;
            while !done.load(Ordering::Acquire) {
                if !wall().is_ok_and(|now| now < deadline) {
                    break;
                }
                match socket.recv_from(&mut buffer) {
                    Ok((length, peer)) => {
                        let from_internal =
                            peer.ip() == *internal.ip() && peer.port() == internal.port();
                        if from_internal {
                            let Some(client) = client else { continue };
                            let mut facts = recorded.lock().unwrap();
                            facts.internal += 1;
                            if socket.send_to(&buffer[..length], client).is_err() {
                                facts.error = Some("forward reply");
                                break;
                            }
                        } else {
                            let mut facts = recorded.lock().unwrap();
                            facts.external += 1;
                            facts.sources.insert(peer);
                            client = Some(peer);
                            if socket
                                .send_to(&buffer[..length], SocketAddr::V4(internal))
                                .is_err()
                            {
                                facts.error = Some("forward");
                                break;
                            }
                        }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => {
                        recorded.lock().unwrap().error = Some("forward receive");
                        break;
                    }
                }
            }
        });
        Ok(Self {
            stop,
            facts,
            task: Some(task),
        })
    }

    /// `(external, internal, sources, error)` seen so far; counters only.
    pub(super) fn facts(&self) -> (usize, usize, BTreeSet<SocketAddr>, Option<&'static str>) {
        let facts = self.facts.lock().unwrap();
        (
            facts.external,
            facts.internal,
            facts.sources.clone(),
            facts.error,
        )
    }

    fn join(&mut self) -> Result<()> {
        self.stop.store(true, Ordering::Release);
        if let Some(task) = self.task.take() {
            task.join()
                .map_err(|_| Error::Invalid("MAPPING_FORWARDER_JOIN"))?;
        }
        Ok(())
    }
}

impl Drop for Forwarder {
    fn drop(&mut self) {
        let _ = self.join();
    }
}

#[test]
fn forwarder_relays_both_directions_and_counts_them() -> Result<()> {
    let internal = UdpSocket::bind("127.0.0.1:0")?;
    internal.set_read_timeout(Some(Duration::from_secs(2)))?;
    let internal_addr = internal.local_addr()?;
    let probe = UdpSocket::bind("127.0.0.1:0")?;
    let external: SocketAddrV4 = probe.local_addr()?.to_string().parse().unwrap();
    drop(probe);
    let forwarder = Forwarder::start(
        external,
        internal_addr.to_string().parse().unwrap(),
        wall()? + 30,
    )?;
    let client = UdpSocket::bind("127.0.0.1:0")?;
    client.set_read_timeout(Some(Duration::from_secs(2)))?;
    client.send_to(b"probe", SocketAddr::V4(external))?;
    let mut buffer = [0u8; 16];
    let (length, peer) = internal.recv_from(&mut buffer)?;
    assert_eq!(&buffer[..length], b"probe");
    assert_eq!(peer, SocketAddr::V4(external));
    internal.send_to(b"reply", peer)?;
    let (length, from) = client.recv_from(&mut buffer)?;
    assert_eq!(&buffer[..length], b"reply");
    assert_eq!(from, SocketAddr::V4(external));
    let (external_hits, internal_hits, sources, error) = forwarder.facts();
    assert_eq!((external_hits, internal_hits, error), (1, 1, None));
    assert_eq!(sources.len(), 1);
    Ok(())
}

/// Drops this Node attributed to one reason code.
fn drops(node: &Node, code: &'static str) -> u64 {
    node.stats.drop_reasons.get(code).copied().unwrap_or(0)
}

/// Drops this Node attributed to a mesh datagram from an endpoint its permit does not declare.
/// The forwarded probe is the only mesh-socket datagram in this fixture and its source is exactly
/// that undeclared endpoint, so the count is attributable to the probe.
fn undeclared_source_drops(node: &Node) -> u64 {
    drops(node, "NATIVE_ENDPOINT_DENIED")
}

fn fixture_limits() -> Limits {
    Limits {
        max_connections: 8,
        max_bytes_per_second: 1_048_576,
        control_objects_per_second: 32,
    }
}

/// The narrower byte ceiling the one authorized SSDP RX case is reviewed for.
///
/// This is a fixture Spec value, not a product default and not a parent-grant field: the grant
/// schema is unchanged, and every lifecycle case keeps [`fixture_limits`].
fn rx_limits() -> Limits {
    Limits {
        max_connections: 8,
        max_bytes_per_second: 16_384,
        control_objects_per_second: 32,
    }
}

/// One attack datagram: larger than the whole per-second ceiling, so no refill can pay for it.
const RX_ATTACK_BYTES: usize = 32_768;

/// The largest IPv4 UDP payload; the default byte bucket needs several real receives to fill.
const DEFAULT_RX_PACKET_BYTES: usize = 65_507;
const DEFAULT_RX_MAX_PACKETS: usize = 24;
const DEFAULT_RX_BURST: Duration = Duration::from_millis(400);

/// The one line this payload writes to the supervisor: strict decimal, no leading zero.
fn arm_line(port: u16) -> String {
    format!("armed {port}\n")
}

/// The only acknowledgement this payload accepts: the supervisor installed both exact rules.
fn ack_ready(line: &str) -> bool {
    line == "1 0\n"
}

/// Runs one authorized work future under the fixture's original absolute deadline.
///
/// The timer is built inside `block_on`, so no tokio time object is created without a runtime.
/// An already-expired deadline is refused before the future is polled at all.
fn rx_work<T>(
    runtime: &tokio::runtime::Runtime,
    deadline: Instant,
    future: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    if Instant::now() >= deadline {
        return Err(io::Error::from(io::ErrorKind::TimedOut));
    }
    runtime.block_on(async {
        tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), future)
            .await
            .unwrap_or_else(|_| Err(io::Error::from(io::ErrorKind::TimedOut)))
    })
}

/// Whether one error is exactly the shared capability's closed identity, never a timeout or a
/// different local refusal.
fn rx_closed(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::PermissionDenied
        && matches!(
            error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<Error>()),
            Some(Error::Invalid("NATIVE_CLOSED"))
        )
}

#[test]
fn mapping_fixture_limits_stay_within_core_bounds() {
    let limits = fixture_limits();
    assert!(limits.max_connections > 0 && limits.max_connections <= 8);
    assert!(limits.max_bytes_per_second > 0 && limits.max_bytes_per_second <= 1_048_576);
    assert!(limits.control_objects_per_second > 0 && limits.control_objects_per_second <= 32);
}

/// A first look at the narrower Spec and the exact handshake encoding: no permit, namespace or
/// FD is involved here, so this is an ordinary unit test rather than an authorized case.
#[test]
fn native_rx_limits_stay_narrow_and_the_arm_line_is_exact() {
    let limits = rx_limits();
    assert_eq!(
        (
            limits.max_connections,
            limits.max_bytes_per_second,
            limits.control_objects_per_second,
        ),
        (8, 16_384, 32)
    );
    assert!(limits.max_connections <= 64);
    assert!(limits.max_bytes_per_second <= 16_777_216);
    assert!(limits.control_objects_per_second <= 32);
    assert!(RX_ATTACK_BYTES as u64 > limits.max_bytes_per_second);
    assert_eq!(arm_line(49_152), "armed 49152\n");
    assert_eq!(arm_line(65_535), "armed 65535\n");
    assert!(ack_ready("1 0\n"));
    assert!(!ack_ready("1 0"));
    assert!(!ack_ready("0 1\n"));
    assert!(!ack_ready("1 0\n\n"));
}

/// The default Native I/O profile needs a multi-packet burst, whose bytes exceed even a full
/// bucket plus its maximum real-time refill. Two positive-control datagrams and the entire burst
/// still fit the initial control bucket; this calculation performs no socket or Native I/O.
#[test]
fn native_default_rx_burst_exceeds_refill_without_exhausting_control() {
    let limits = fixture_limits();
    assert_eq!(
        (
            limits.max_connections,
            limits.max_bytes_per_second,
            limits.control_objects_per_second,
        ),
        (8, 1_048_576, 32)
    );
    assert_eq!(DEFAULT_RX_PACKET_BYTES, 65_507);
    assert_eq!(DEFAULT_RX_MAX_PACKETS, 24);
    assert_eq!(DEFAULT_RX_BURST, Duration::from_millis(400));
    assert!((DEFAULT_RX_PACKET_BYTES as u64) < limits.max_bytes_per_second);
    let unit = 1_000_000_000u128;
    let burst = DEFAULT_RX_MAX_PACKETS as u128 * DEFAULT_RX_PACKET_BYTES as u128 * unit;
    let ceiling = u128::from(limits.max_bytes_per_second);
    assert!(burst > ceiling * unit + ceiling * DEFAULT_RX_BURST.as_nanos());
    assert!(DEFAULT_RX_MAX_PACKETS + 2 < usize::from(limits.control_objects_per_second));
}

/// The deadline helper never polls work whose absolute deadline already passed.
#[test]
fn rx_work_rejects_an_expired_deadline_without_polling() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a timer runtime");
    let mut polled = false;
    let result = rx_work(&runtime, Instant::now(), async {
        polled = true;
        Ok::<(), io::Error>(())
    });
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert!(!polled, "an expired deadline must not poll the future");
    let result = rx_work(&runtime, Instant::now() + Duration::from_secs(1), async {
        Ok::<u8, io::Error>(7)
    });
    assert_eq!(result.unwrap(), 7);
}

/// Only the shared revocation identity is accepted as a closed permit; a timeout, another Native
/// error or a plain message is not.
#[test]
fn rx_closed_accepts_only_the_shared_revocation() {
    let closed = io::Error::new(
        io::ErrorKind::PermissionDenied,
        Error::Invalid("NATIVE_CLOSED"),
    );
    assert!(rx_closed(&closed));
    assert!(!rx_closed(&io::Error::from(io::ErrorKind::TimedOut)));
    let other = io::Error::new(
        io::ErrorKind::PermissionDenied,
        Error::Invalid("NATIVE_MAPPING_NOT_CURRENT"),
    );
    assert!(!rx_closed(&other));
    let plain = io::Error::new(
        io::ErrorKind::PermissionDenied,
        "NATIVE_MAPPING_SOCKET_EXHAUSTED",
    );
    assert!(!rx_closed(&plain));
}

fn permit(ids: &[Identity; 3], protocol: MappingProtocol, limits: Limits) -> Result<HostPermit> {
    let build = fixture_build_authority()?;
    let mapping = build
        .gateway_mapping
        .clone()
        .ok_or(Error::Invalid("MAPPING_FIXTURE_ROLE"))?;
    let ports = if protocol == MappingProtocol::Upnp {
        vec![49_152]
    } else {
        Vec::new()
    };
    if build.public_dht
        || build.discovery_peers
        || mapping.protocols != [protocol]
        || mapping.mesh != MESH
        || mapping.gateway != *GATEWAY.ip()
        || mapping.upnp_http_ports != ports
    {
        return Err(Error::Invalid("MAPPING_FIXTURE_ROLE"));
    }
    // SAFETY: the static interface name is NUL terminated.
    let index = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
    if index == 0 {
        return Err(Error::Invalid("MAPPING_FIXTURE_INTERFACE"));
    }
    let spec = Spec {
        network_id: network_id(&ids[0].public()),
        local_node_id: ids[0].id(),
        pins: build.pins,
        created_at: build.created_at,
        expires_at: build.expires_at,
        hosts: ids
            .iter()
            .zip([
                Host::new("local").unwrap(),
                Host::new("work").unwrap(),
                Host::new("archlinux30").unwrap(),
            ])
            .map(|(id, host)| HostBinding {
                host,
                public_key: id.public(),
                group: Group::new("local").unwrap(),
            })
            .collect(),
        interfaces: vec![Interface {
            name: "lo".into(),
            index,
            addresses: vec![(*MESH.ip()).into()],
        }],
        allowed_endpoints: vec![Endpoint {
            host: Host::new("local").unwrap(),
            protocol: Protocol::Udp,
            address: MESH.into(),
        }],
        listeners: vec![Listener {
            protocol: Protocol::Udp,
            address: MESH.into(),
            sources: [*MESH.ip(), *EXTERNAL.ip(), *GATEWAY.ip()]
                .into_iter()
                .map(|network| Source {
                    network: network.into(),
                    prefix: 32,
                })
                .collect(),
        }],
        limits,
        cleanup_id: build.cleanup_id,
        public_dht: false,
        discovery_peers: false,
        gateway_mapping: Some(mapping),
    };
    HostPermit::isolated_fixture(
        spec.clone(),
        &spec,
        anchor("BEE_NATIVE_HOST_USERNS")?,
        anchor("BEE_NATIVE_HOST_NETNS")?,
    )
}

pub(super) fn drive(
    runtime: &tokio::runtime::Runtime,
    node: &mut Node,
    started: Instant,
    deadline: Instant,
    mut ready: impl FnMut(&Node) -> bool,
) -> Result<()> {
    runtime.block_on(async {
        loop {
            let now = u64::try_from(started.elapsed().as_millis())
                .map_err(|_| Error::Invalid("MAPPING_FIXTURE_CLOCK"))?;
            node.poll(wall()?, now)?;
            if ready(node) {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(Error::Invalid("MAPPING_FIXTURE_DEADLINE"));
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
}

/// What the PCP/PMP fixture saw, in the shape the run assertions read.
fn wire_counts(gateway: &Gateway) -> (usize, usize, usize, usize, Option<&'static str>) {
    let facts = gateway.facts.lock().unwrap();
    (
        facts.maps,
        facts.deletes,
        facts.map_queries,
        facts.sources.len(),
        facts.error,
    )
}

/// What the IGD fixture saw, in the same shape. `sources` counts SSDP searches, and `maps`/
/// `deletes` are the table's own install/removal log rather than a placeholder counter.
fn igd_counts(igd: &Igd) -> (usize, usize, usize, usize, Option<&'static str>) {
    let facts = igd.facts.lock().unwrap();
    (
        facts.ledger.installed.len(),
        facts.ledger.removed.len(),
        facts.queries,
        facts.searches,
        facts.error,
    )
}

fn run(protocol: MappingProtocol) -> Result<()> {
    let started = Instant::now();
    let deadline = started + Duration::from_secs(20);
    let build = fixture_build_authority()?;
    let expires = build.expires_at;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let scratch = Scratch::new()?;
    let ids = [
        Identity::generate()?,
        Identity::generate()?,
        Identity::generate()?,
    ];
    let network = network_id(&ids[0].public());
    let capability = permit(&ids, protocol, fixture_limits())?;
    let authority = Identity::generate()?;
    let at = wall()?;
    let member_expires = (at + 60).min(expires);
    let ticket = Ticket::sign(
        TicketClaims {
            network,
            subject: ids[0].public(),
            revision: 1,
            not_before: at,
            expires: member_expires,
            relay: true,
            data: true,
            revoked: false,
        },
        &authority,
    )?;
    let root = crate::identity::create(&scratch.0.join("governance-key"))?;
    let root_public = root.public();
    let node_id = ids[0].id();
    let actions = [
        Action::AddMember(AddMember {
            node: node_id,
            expires: member_expires,
            relay: true,
            data: true,
        }),
        Action::SetConnectivityPolicy(SetConnectivityPolicy {
            node: node_id,
            mapping_allow: true,
            dht_allow: DhtMode::Off,
        }),
        Action::SetIpPool(SetIpPool {
            pool: [41; 16],
            realm: [1; 16],
            address: "10.0.0.0".parse().unwrap(),
            prefix_len: 24,
            kind: PoolKind::Member,
            lease_secs: 60,
        }),
        Action::ReserveAddress(ReserveAddress {
            claim: [1; 32],
            realm: [1; 16],
            pool: [41; 16],
            node: node_id,
            address: "10.0.0.1".parse().unwrap(),
            kind: ClaimKind::Static,
            generation: 1,
            valid_until: member_expires,
        }),
        Action::SetConnectivityPolicy(SetConnectivityPolicy {
            node: node_id,
            mapping_allow: true,
            dht_allow: DhtMode::Off,
        }),
    ];
    let ops = actions
        .into_iter()
        .enumerate()
        .map(|(i, action)| {
            Op::signed(
                &root,
                Claims {
                    network,
                    epoch: 1,
                    author_seq: i as u64 + 1,
                    issued: at,
                    expires: PERMANENT,
                    capability_proof: [0; 32],
                    parents: vec![],
                },
                action,
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let [identity, _second, _third] = ids;
    let mut node = Node::bind_native_member(
        identity,
        crate::enrollment::Config {
            ticket,
            authorities: vec![authority.public()],
            sequence_file: scratch.0.join("member-sequence"),
            legacy_mode: None,
        },
        &[MESH.into()],
        crate::Limits {
            memory_bytes: crate::Limits::default().memory_bytes + crate::management::MEMORY_BOUND,
            ..Default::default()
        },
        capability.clone(),
        at,
        0,
    )?;
    // UPnP needs an IGD over SSDP and HTTP; the wire gateway serves PCP and PMP.
    let mut wire = (protocol != MappingProtocol::Upnp)
        .then(|| Gateway::start(protocol, expires, EXTERNAL, 6))
        .transpose()?;
    let mut igd = (protocol == MappingProtocol::Upnp)
        .then(|| Igd::start(*GATEWAY.ip(), GATEWAY_HTTP_PORT, Schema::AddAny))
        .transpose()?;
    let scenario = (|| -> Result<(u64, u64, u64, SocketAddrV4)> {
        node.enable_management(
            crate::management::Config {
                state_file: scratch.0.join("management"),
                governance_public: root_public,
                epoch: 1,
                realm: [1; 16],
                initialize: true,
            },
            Some(root),
            at,
            0,
        )?;
        for (i, op) in ops[..4].iter().enumerate() {
            node.submit_config(op.clone(), wall()?, started.elapsed().as_millis() as u64)?;
            drive(&runtime, &mut node, started, deadline, |node| {
                node.management_ready()
                    && node
                        .management_state()
                        .is_some_and(|state| state.head().0 == i as u64 + 1)
            })?;
        }
        drive(&runtime, &mut node, started, deadline, |node| {
            node.management_view
                .as_ref()
                .is_some_and(|view| view.active() && view.addresses.active().len() == 1)
        })?;
        capability.check_socket_namespace(&node.sockets[0])?;
        if crate::native::check_udp_socket(&capability, &node.sockets[0])? != SocketAddr::V4(MESH) {
            return Err(Error::Invalid("MAPPING_FIXTURE_MESH_FD"));
        }
        let cookie = socket_cookie(&node.sockets[0])?;
        node.enable_port_mapping(
            portmapper::GatewayBinding {
                local_addr: *MESH.ip(),
                gateway_addr: *GATEWAY.ip(),
                interface: "lo".into(),
            },
            runtime.handle(),
        )?;
        let mapped = drive(&runtime, &mut node, started, deadline, |node| {
            node.port_mapping_observation().is_some()
                && node
                    .native_mapping_snapshot_for_test()
                    .is_some_and(|s| s.mapping_scope.is_some())
        });
        if let (Err(error), Some(fixture)) = (&mapped, igd.as_ref()) {
            // The window is short; report what the fixture and the node actually saw, then fail.
            // The backend projection is read once: a second read could already describe a later
            // attempt, so the two lines below would disagree.
            let facts = fixture.facts.lock().unwrap();
            let snapshot = node.native_mapping_snapshot_for_test();
            eprintln!(
                "upnp diagnostic searches={} replies={} descriptions={} schemas={} actions={:?} \
                 entries={} maps={} deletes={} queries={} fixture_error={:?} node_observation={} \
                 node_scope={} error={error:?}",
                facts.searches,
                facts.replies,
                facts.descriptions,
                facts.schemas,
                facts.actions,
                facts.ledger.entries.len(),
                facts.ledger.installed.len(),
                facts.ledger.removed.len(),
                facts.queries,
                facts.error,
                node.port_mapping_observation().is_some(),
                snapshot
                    .as_ref()
                    .is_some_and(|snapshot| snapshot.mapping_scope.is_some()),
            );
            // The backend's own classification of the last failure, then the counters this Node
            // recorded for it: a timeout, a refusal and a codec failure stay distinguishable.
            let counts = snapshot
                .as_ref()
                .map(|snapshot| snapshot.failure_counts)
                .unwrap_or_default();
            eprintln!(
                "upnp diagnostic failure={:?} failures(timeout={} refused={} unsupported={} \
                 other={}) drops(timeout={} refused={} unsupported={} failed={} \
                 endpoint_denied={})",
                snapshot.as_ref().and_then(|snapshot| snapshot.failure),
                counts.timeout,
                counts.refused,
                counts.unsupported,
                counts.other,
                drops(&node, "PORT_MAPPING_TIMEOUT"),
                drops(&node, "PORT_MAPPING_REFUSED"),
                drops(&node, "PORT_MAPPING_UNSUPPORTED"),
                drops(&node, "PORT_MAPPING_FAILED"),
                drops(&node, "NATIVE_ENDPOINT_DENIED"),
            );
        }
        mapped?;
        let a = node
            .native_mapping_snapshot_for_test()
            .and_then(|s| s.mapping_scope)
            .ok_or(Error::Invalid("MAPPING_FIXTURE_FIRST_SCOPE"))?;
        let first = node
            .port_mapping_observation()
            .ok_or(Error::Invalid("MAPPING_FIXTURE_FIRST_OBSERVATION"))?;
        // An IGD names its own address and picks the external port; the wire protocols answer
        // with the declared tuple.
        let external_ok = if protocol == MappingProtocol::Upnp {
            first.external.ip() == GATEWAY.ip() && first.external.port() != 0
        } else {
            first.external == EXTERNAL
        };
        if !external_ok || first.local != MESH {
            return Err(Error::Invalid("MAPPING_FIXTURE_FIRST_TUPLE"));
        }
        // Gate C stage 1: the tuple the mapping just granted must really reach this Node's own
        // mesh socket. The observer talks from a declared mesh port, the forwarder stands in for
        // the NAT, and the Node's own HopAuth failure counter proves the datagram arrived.
        // The IGD fixture records mappings but forwards nothing, so the reachability probe is a
        // wire-protocol fact only.
        if protocol != MappingProtocol::Upnp {
            let observer = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 3), 47821))?;
            let observer_source = SocketAddr::V4(
                observer
                    .local_addr()?
                    .to_string()
                    .parse::<SocketAddrV4>()
                    .map_err(|_| Error::Invalid("MAPPING_FIXTURE_OBSERVER"))?,
            );
            let forwarder = Forwarder::start(EXTERNAL, MESH, wall()? + 60)?;
            let denied_before = undeclared_source_drops(&node);
            observer.send_to(b"chain-probe", SocketAddr::V4(EXTERNAL))?;
            let mut facts = (0usize, 0usize, BTreeSet::new(), None);
            let probe_deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < probe_deadline {
                node.poll(wall()?, started.elapsed().as_millis() as u64)?;
                facts = forwarder.facts();
                if facts.0 >= 1 && undeclared_source_drops(&node) > denied_before {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            let (external_hits, internal_hits, forward_sources, forward_error) = facts;
            drop(forwarder);
            let denied = undeclared_source_drops(&node).saturating_sub(denied_before);
            // The probe arrives from the forwarded tuple, which this permit does not declare as an
            // endpoint, so the per-datagram permit denial is the arrival proof; a reply is impossible.
            if forward_error.is_some()
                || external_hits < 1
                || !forward_sources.contains(&observer_source)
                || denied == 0
            {
                return Err(Error::Invalid("MAPPING_FIXTURE_MAPPING_NOT_REACHABLE"));
            }
            eprintln!(
                "native_mapping_chain tuple={EXTERNAL} observer={observer_source} forwarded={external_hits} returned={internal_hits} undeclared_source={denied} arrived_and_rejected=true"
            );
        }
        node.submit_config(
            ops[4].clone(),
            wall()?,
            started.elapsed().as_millis() as u64,
        )?;
        // The new policy head retires the old answer during polling, so latch the
        // withdrawal instead of sampling it before the loop can run.
        let mut withdrawn = false;
        drive(&runtime, &mut node, started, deadline, |node| {
            withdrawn |= node.port_mapping_observation().is_none();
            node.management_ready()
                && node
                    .management_state()
                    .is_some_and(|state| state.head().0 == 5)
                && node.port_mapping_observation().is_some()
                && node
                    .native_mapping_snapshot_for_test()
                    .and_then(|s| s.mapping_scope)
                    .is_some_and(|b| b != a)
        })?;
        let second = node
            .port_mapping_observation()
            .ok_or(Error::Invalid("MAPPING_FIXTURE_SECOND_OBSERVATION"))?;
        let b = node
            .native_mapping_snapshot_for_test()
            .and_then(|s| s.mapping_scope)
            .ok_or(Error::Invalid("MAPPING_FIXTURE_SECOND_SCOPE"))?;
        if !withdrawn {
            return Err(Error::Invalid("MAPPING_FIXTURE_NO_WITHDRAWAL"));
        }
        let resumed_ok = if protocol == MappingProtocol::Upnp {
            second.external.ip() == GATEWAY.ip() && second.external.port() != 0
        } else {
            second.external == EXTERNAL
        };
        if !resumed_ok {
            return Err(Error::Invalid("MAPPING_FIXTURE_RESUMED_EXTERNAL"));
        }
        if second.generation <= first.generation {
            return Err(Error::Invalid("MAPPING_FIXTURE_RESUMED_GENERATION"));
        }
        if second.validation_deadline_ms <= second.observed_ms {
            return Err(Error::Invalid("MAPPING_FIXTURE_RESUMED_DEADLINE"));
        }
        if socket_cookie(&node.sockets[0])? != cookie {
            return Err(Error::Invalid("MAPPING_FIXTURE_RESUMED_SOCKET"));
        }
        Ok((a, b, cookie, second.external))
    })();
    let cleanup = runtime.block_on(node.disable_port_mapping());
    drop(node);
    let mut joined = Ok(());
    let mut seen = (0usize, 0usize, 0usize, 0usize, None);
    if let Some(gateway) = wire.as_mut() {
        joined = gateway.join();
        seen = wire_counts(gateway);
    }
    if let Some(igd) = igd.as_mut() {
        joined = igd.join();
        seen = igd_counts(igd);
    }
    // Read before the fixture is dropped: the cleanup above already ran, so a real deletion shows
    // up here. Only this run's own tuple is asked about, because an IGD may keep a superseded
    // entry of an earlier attempt until its own lease ends.
    let ledgers = igd.as_ref().map(|igd| {
        let facts = igd.facts.lock().unwrap();
        (
            facts.ledger.removed.clone(),
            facts.ledger.entries.keys().cloned().collect::<Vec<_>>(),
        )
    });
    let http = igd.as_ref().map_or(0, |igd| igd.http);
    let (maps, deletes, queries, sources, gateway_error) = seen;
    drop(wire);
    drop(igd);
    drop(runtime);
    // Rebinding evidence is per protocol: the wire protocols own the declared 5351 control socket,
    // while the IGD owns SSDP on 1900 and its own HTTP control surface. 5351 is never counted as
    // UPnP evidence, because an IGD fixture never binds it.
    let mesh_rebound = UdpSocket::bind(MESH);
    let control_rebound = match protocol {
        MappingProtocol::Pcp | MappingProtocol::NatPmp => UdpSocket::bind(GATEWAY).is_ok(),
        MappingProtocol::Upnp => igd_released(*GATEWAY.ip(), http),
    };
    cleanup?;
    joined?;
    let (a, b, cookie, published) = scenario?;
    assert!(
        gateway_error.is_none(),
        "gateway protocol failure: {gateway_error:?}"
    );
    assert!(maps >= 2 && deletes >= 1);
    if protocol == MappingProtocol::NatPmp {
        assert!(queries >= 2);
    }
    assert!(
        mesh_rebound.is_ok(),
        "the owned Mesh socket must be released"
    );
    assert!(
        control_rebound,
        "the mapping control socket or the IGD resources must be released"
    );
    if protocol == MappingProtocol::Upnp {
        let (removed, entries) = ledgers.ok_or(Error::Invalid("MAPPING_FIXTURE_IGD_LEDGER"))?;
        // The cleanup must have deleted the tuple this run published, and that entry must be gone.
        assert!(
            removed
                .iter()
                .any(|tuple| tuple.external == published.port()
                    && tuple.protocol == "UDP"
                    && tuple.remote_host.is_empty()
                    && tuple.internal_client == *MESH.ip()
                    && tuple.internal_port == MESH.port()),
            "cleanup must delete the published mapping: {removed:?}"
        );
        assert!(
            !entries
                .iter()
                .any(|(_, external, protocol)| *external == published.port() && protocol == "UDP"),
            "the published entry must be gone after cleanup: {entries:?}"
        );
    }
    eprintln!(
        "native_mapping protocol={protocol:?} maps={maps} cleanup_attempts={deletes} control_sources={sources} scope_a={a} scope_b={b} mesh_cookie={cookie} resources_rebound=true remote_nat_delete_proven=false control_cookie_separately_measured=false"
    );
    Ok(())
}

#[test]
#[ignore = "requires fixed current mapping authorization and owned namespace"]
fn owned_native_pmp_mapping_lifecycle() -> Result<()> {
    run(MappingProtocol::NatPmp)
}

#[test]
#[ignore = "requires fixed current mapping authorization and owned namespace"]
fn owned_native_pcp_mapping_lifecycle() -> Result<()> {
    run(MappingProtocol::Pcp)
}

#[test]
#[ignore = "requires fixed current mapping authorization and owned namespace"]
fn owned_native_upnp_mapping_lifecycle() -> Result<()> {
    run(MappingProtocol::Upnp)
}

/// Borrows an inherited pipe descriptor by number.
///
/// The descriptor belongs to the supervisor, not to this process: nothing here closes it or turns
/// it into an owned `File`/`OwnedFd`. `F_GETFD` only proves the inherited number is still open.
fn inherited_fd(name: &str) -> Result<RawFd> {
    let fd: RawFd = std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|fd| *fd >= 0)
        .ok_or(Error::Invalid("MAPPING_FIXTURE_FD"))?;
    // SAFETY: F_GETFD inspects one inherited descriptor by number and takes no pointer arguments.
    if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
        return Err(Error::Invalid("MAPPING_FIXTURE_FD"));
    }
    Ok(fd)
}

/// Writes the whole acknowledged line to the supervisor's write end.
fn write_fd_line(fd: RawFd, line: &[u8]) -> Result<()> {
    let mut offset = 0;
    while offset < line.len() {
        // SAFETY: `fd` is the inherited write end borrowed for this call; the remaining slice is
        // live for the call, and this process never closes or takes ownership of the descriptor.
        let written =
            unsafe { libc::write(fd, line[offset..].as_ptr().cast(), line.len() - offset) };
        if written < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error.into());
        }
        if written == 0 {
            return Err(Error::Invalid("MAPPING_FIXTURE_FD"));
        }
        offset += written as usize;
    }
    Ok(())
}

/// Reads one acknowledged line inside the fixture's original deadline.
///
/// Every iteration polls for the remaining time, so a partial line can never block the test; the
/// supervisor writes `1 0\n` only after its exact rules are installed and read back.
fn read_ack(fd: RawFd, deadline: Instant) -> Result<String> {
    let mut line = Vec::with_capacity(8);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::Invalid("MAPPING_FIXTURE_ACK_TIMEOUT"));
        }
        let millis = i32::try_from(remaining.as_millis()).unwrap_or(i32::MAX);
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one initialized pollfd is borrowed for the call and never outlives it.
        let ready = unsafe { libc::poll(std::ptr::from_mut(&mut poll), 1, millis) };
        if ready < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error.into());
        }
        if ready == 0 {
            return Err(Error::Invalid("MAPPING_FIXTURE_ACK_TIMEOUT"));
        }
        let mut buffer = [0u8; 8];
        // SAFETY: `fd` is the inherited read end borrowed for this call and the buffer is writable
        // for its whole length; this process never closes or owns the descriptor.
        let read = unsafe { libc::read(fd, buffer.as_mut_ptr().cast(), buffer.len()) };
        if read < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error.into());
        }
        if read == 0 {
            return Err(Error::Invalid("MAPPING_FIXTURE_ACK_EOF"));
        }
        line.extend_from_slice(&buffer[..read as usize]);
        if line.contains(&b'\n') {
            return String::from_utf8(line).map_err(|_| Error::Invalid("MAPPING_FIXTURE_ACK_LINE"));
        }
        if line.len() > 8 {
            return Err(Error::Invalid("MAPPING_FIXTURE_ACK_LINE"));
        }
    }
}

/// A plain discovery GET: no scope, no body and no headers, exactly the descriptor the fixture
/// serves. This is a real same-permit HTTP exchange, not a Core metadata read.
fn igd_descriptor_request(target: SocketAddrV4) -> controlled::HttpRequest {
    controlled::HttpRequest {
        target: SocketAddr::V4(target),
        method: controlled::Method::Get,
        path_and_query: IGD_DESCRIPTOR_PATH.into(),
        headers: Vec::new(),
        body: Vec::new(),
    }
}

/// Authorized single-packet Native SSDP RX budget case.
///
/// The supervisor owns the namespace: this payload never runs `nft` and has no capability. It
/// announces the control port it really bound, waits for the exact acknowledgement, receives one
/// legitimate gateway reply on this same datagram and then sends exactly one attack datagram.
#[test]
#[ignore = "requires fixed current mapping authorization and owned namespace"]
fn owned_native_upnp_rx_budget() -> Result<()> {
    run_upnp_rx_budget(false)
}

/// Authorized receive pressure at the original Native I/O limits, not a Node heap-budget or
/// complete UPnP proof. The controlled sender uses the declared gateway source, one packet at a
/// time; the narrower case keeps its original non-gateway source.
#[test]
#[ignore = "requires fixed current mapping authorization and owned namespace"]
fn owned_native_upnp_default_rx_budget() -> Result<()> {
    run_upnp_rx_budget(true)
}

/// Keeps the original narrow single-packet branch and its shared lifecycle checks together with
/// the default-profile branch. Neither profile changes a product limit or the supervisor grant.
fn run_upnp_rx_budget(default_budget: bool) -> Result<()> {
    let started = Instant::now();
    let deadline = started + Duration::from_secs(20);
    let build = fixture_build_authority()?;
    let expires = build.expires_at;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let scratch = Scratch::new()?;
    let ids = [
        Identity::generate()?,
        Identity::generate()?,
        Identity::generate()?,
    ];
    let network = network_id(&ids[0].public());
    let limits = if default_budget {
        fixture_limits()
    } else {
        rx_limits()
    };
    let capability = permit(&ids, MappingProtocol::Upnp, limits.clone())?;
    let authority = Identity::generate()?;
    let at = wall()?;
    let member_expires = (at + 60).min(expires);
    let ticket = Ticket::sign(
        TicketClaims {
            network,
            subject: ids[0].public(),
            revision: 1,
            not_before: at,
            expires: member_expires,
            relay: true,
            data: true,
            revoked: false,
        },
        &authority,
    )?;
    let root = crate::identity::create(&scratch.0.join("governance-key"))?;
    let root_public = root.public();
    let node_id = ids[0].id();
    let actions = [
        Action::AddMember(AddMember {
            node: node_id,
            expires: member_expires,
            relay: true,
            data: true,
        }),
        Action::SetConnectivityPolicy(SetConnectivityPolicy {
            node: node_id,
            mapping_allow: true,
            dht_allow: DhtMode::Off,
        }),
        Action::SetIpPool(SetIpPool {
            pool: [41; 16],
            realm: [1; 16],
            address: "10.0.0.0".parse().unwrap(),
            prefix_len: 24,
            kind: PoolKind::Member,
            lease_secs: 60,
        }),
        Action::ReserveAddress(ReserveAddress {
            claim: [1; 32],
            realm: [1; 16],
            pool: [41; 16],
            node: node_id,
            address: "10.0.0.1".parse().unwrap(),
            kind: ClaimKind::Static,
            generation: 1,
            valid_until: member_expires,
        }),
        Action::SetConnectivityPolicy(SetConnectivityPolicy {
            node: node_id,
            mapping_allow: true,
            dht_allow: DhtMode::Off,
        }),
    ];
    let ops = actions
        .into_iter()
        .enumerate()
        .map(|(i, action)| {
            Op::signed(
                &root,
                Claims {
                    network,
                    epoch: 1,
                    author_seq: i as u64 + 1,
                    issued: at,
                    expires: PERMANENT,
                    capability_proof: [0; 32],
                    parents: vec![],
                },
                action,
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let [identity, _second, _third] = ids;
    let mut node = Node::bind_native_member(
        identity,
        crate::enrollment::Config {
            ticket,
            authorities: vec![authority.public()],
            sequence_file: scratch.0.join("member-sequence"),
            legacy_mode: None,
        },
        &[MESH.into()],
        crate::Limits {
            memory_bytes: crate::Limits::default().memory_bytes + crate::management::MEMORY_BOUND,
            ..Default::default()
        },
        capability.clone(),
        at,
        0,
    )?;
    let mut igd = Igd::start(*GATEWAY.ip(), GATEWAY_HTTP_PORT, Schema::AddAny)?;
    node.enable_management(
        crate::management::Config {
            state_file: scratch.0.join("management"),
            governance_public: root_public,
            epoch: 1,
            realm: [1; 16],
            initialize: true,
        },
        Some(root),
        at,
        0,
    )?;
    for (i, op) in ops[..4].iter().enumerate() {
        node.submit_config(op.clone(), wall()?, started.elapsed().as_millis() as u64)?;
        drive(&runtime, &mut node, started, deadline, |node| {
            node.management_ready()
                && node
                    .management_state()
                    .is_some_and(|state| state.head().0 == i as u64 + 1)
        })?;
    }
    drive(&runtime, &mut node, started, deadline, |node| {
        node.management_view
            .as_ref()
            .is_some_and(|view| view.active() && view.addresses.active().len() == 1)
    })?;
    capability.check_socket_namespace(&node.sockets[0])?;
    if crate::native::check_udp_socket(&capability, &node.sockets[0])? != SocketAddr::V4(MESH) {
        return Err(Error::Invalid("MAPPING_FIXTURE_MESH_FD"));
    }
    let binding = portmapper::GatewayBinding {
        local_addr: *MESH.ip(),
        gateway_addr: *GATEWAY.ip(),
        interface: "lo".into(),
    };
    let view = node
        .management_view
        .as_ref()
        .ok_or(Error::Invalid("MAPPING_FIXTURE_VIEW"))?;
    let member = node.native_member_fence(0, 0)?;
    let (factory, config) =
        Factory::prepare(capability.clone(), &node.sockets[0], &binding, member, view)?;
    let client = {
        // `new_bound_controlled` needs the runtime that will drive its service.
        let _entered = runtime.enter();
        Client::new_bound_controlled(config, binding.clone(), factory.clone())
            .map_err(|_| Error::Invalid("MAPPING_FIXTURE_CLIENT"))?
    };
    // The actual receiver of the real client, never a fabricated watch channel.
    factory.attach(client.watch_binding_state())?;
    loop {
        let state = client.binding_state();
        if state.valid && state.revision != u64::MAX {
            break;
        }
        if Instant::now() >= deadline {
            return Err(Error::Invalid("MAPPING_FIXTURE_BINDING"));
        }
        runtime.block_on(async { tokio::time::sleep(Duration::from_millis(2)).await });
    }
    let datagram = {
        let _entered = runtime.enter();
        factory.datagram(
            &binding,
            controlled::Protocol::UpnpSsdp,
            controlled::Purpose::Live,
        )?
    };
    let control = match datagram.local_addr()? {
        SocketAddr::V4(address)
            if *address.ip() == *MESH.ip()
                && address.port() != 0
                && address.port() != MESH.port() =>
        {
            address
        }
        _ => return Err(Error::Invalid("MAPPING_FIXTURE_CONTROL")),
    };
    // One real, small SSDP exchange on this same Native datagram first proves the socket is live
    // and seeds the byte bucket with a legitimate charge. The reply must come from the gateway.
    let search = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    let ssdp_search = SocketAddr::V4(SocketAddrV4::new(SSDP_MULTICAST, 1900));
    let gateway_reply = SocketAddr::V4(SocketAddrV4::new(*GATEWAY.ip(), 1900));
    if rx_work(&runtime, deadline, datagram.send_to(search, ssdp_search))? != search.len() {
        return Err(Error::Invalid("MAPPING_FIXTURE_SEARCH"));
    }
    let mut reply = [0u8; 1024];
    let (read, source) = rx_work(&runtime, deadline, datagram.recv_from(&mut reply))?;
    let text = String::from_utf8_lossy(&reply[..read]);
    if source != gateway_reply
        || !text.starts_with("HTTP/1.1 200")
        || !text.contains("InternetGatewayDevice:1")
    {
        return Err(Error::Invalid("MAPPING_FIXTURE_SSDP_REPLY"));
    }
    // Binding 1900 needs no privilege and coexists with the fixture's wildcard socket through the
    // existing `reuse_socket` helper; this process still gains no capability.
    let attack_source = SocketAddrV4::new(
        if default_budget {
            *GATEWAY.ip()
        } else {
            Ipv4Addr::new(11, 0, 0, 2)
        },
        1900,
    );
    let attacker = UdpSocket::from(reuse_socket(attack_source, libc::SOCK_DGRAM)?);
    // The supervisor alone installs the exact input and output head rules. This payload only
    // announces the actual control port and waits for the acknowledgement, so it never runs `nft`.
    let armed = inherited_fd("BEE_NATIVE_LIFECYCLE_ARMED_FD")?;
    let ack = inherited_fd("BEE_NATIVE_RX_ACK_FD")?;
    if Instant::now() >= deadline {
        return Err(Error::Invalid("MAPPING_FIXTURE_DEADLINE"));
    }
    write_fd_line(armed, arm_line(control.port()).as_bytes())?;
    if !ack_ready(&read_ack(ack, deadline)?) {
        return Err(Error::Invalid("MAPPING_FIXTURE_ACK"));
    }
    // Never send the attack after the work deadline: the acknowledgement may have completed just
    // as the timer expired, and every later observation still has to fit the same 20s.
    if Instant::now() >= deadline {
        return Err(Error::Invalid("MAPPING_FIXTURE_DEADLINE"));
    }
    let mut large_received = 0usize;
    let mut large_accepted_bytes = 0usize;
    let mut burst_elapsed = Duration::ZERO;
    if default_budget {
        // prepare/new_bound_controlled only establish metadata and a kernel-event listener. No
        // local port, probe or mapping is requested, so that service performs no Native I/O. The
        // permit starts with 32 control units and only the search/reply above spent two: even all
        // 24 receives cannot exhaust control. Refill only increases that lower bound.
        if attacker.local_addr()? != SocketAddr::V4(attack_source) {
            return Err(Error::Invalid("MAPPING_FIXTURE_DEFAULT_RX_SOURCE"));
        }
        attacker.set_nonblocking(true)?;
        let pressure = vec![0xABu8; DEFAULT_RX_PACKET_BYTES];
        let mut received = vec![0u8; DEFAULT_RX_PACKET_BYTES];
        let burst_started = Instant::now();
        let burst_deadline = deadline.min(burst_started + DEFAULT_RX_BURST);
        let mut limited = false;
        for _ in 0..DEFAULT_RX_MAX_PACKETS {
            if Instant::now() >= burst_deadline {
                return Err(Error::Invalid("MAPPING_FIXTURE_DEFAULT_RX_DEADLINE"));
            }
            if attacker.send_to(&pressure, SocketAddr::V4(control))? != pressure.len() {
                return Err(Error::Invalid("MAPPING_FIXTURE_ATTACK"));
            }
            // Never queue the next packet until this Native receive consumed the previous one.
            // A full-size buffer avoids source/length rejection after a successful byte charge.
            let result = rx_work(&runtime, burst_deadline, datagram.recv_from(&mut received));
            if Instant::now() >= burst_deadline {
                return Err(Error::Invalid("MAPPING_FIXTURE_DEFAULT_RX_DEADLINE"));
            }
            match result {
                Ok((read, source)) => {
                    if read != pressure.len() || source != gateway_reply || received != pressure {
                        return Err(Error::Invalid("MAPPING_FIXTURE_DEFAULT_RX_PACKET"));
                    }
                    large_received += 1;
                    large_accepted_bytes += read;
                }
                Err(refused) => {
                    let code = refused
                        .get_ref()
                        .and_then(|inner| inner.downcast_ref::<Error>());
                    if refused.kind() != io::ErrorKind::PermissionDenied
                        || !matches!(code, Some(Error::Invalid("NATIVE_RATE_LIMIT")))
                    {
                        return Err(Error::Invalid("MAPPING_FIXTURE_RATE_LIMIT"));
                    }
                    // receive() consumed this one queued packet before returning the exact
                    // budget error. It is included in consumed count, not accepted byte count.
                    large_received += 1;
                    limited = true;
                    break;
                }
            }
        }
        burst_elapsed = burst_started.elapsed();
        drop(attacker);
        if Instant::now() >= burst_deadline || burst_elapsed >= DEFAULT_RX_BURST {
            return Err(Error::Invalid("MAPPING_FIXTURE_DEFAULT_RX_DEADLINE"));
        }
        if !limited || large_accepted_bytes == 0 {
            return Err(Error::Invalid("MAPPING_FIXTURE_DEFAULT_RX_NO_LIMIT"));
        }
    } else {
        // Exactly one datagram after the acknowledgement. Its true `MSG_TRUNC` length is larger
        // than the whole per-second ceiling, so the shared charge must refuse it deterministically.
        let attack = vec![0xABu8; RX_ATTACK_BYTES];
        if attacker.send_to(&attack, SocketAddr::V4(control))? != RX_ATTACK_BYTES {
            return Err(Error::Invalid("MAPPING_FIXTURE_ATTACK"));
        }
        // The only packet this source sends is already queued; release its bind before the
        // remaining assertions so no fixture socket outlives the success output.
        drop(attacker);
        let mut tiny = [0u8; 256];
        let refused = rx_work(&runtime, deadline, datagram.recv_from(&mut tiny))
            .expect_err("the oversized attack must be refused");
        let code = refused
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Error>());
        if refused.kind() != std::io::ErrorKind::PermissionDenied
            || !matches!(code, Some(Error::Invalid("NATIVE_RATE_LIMIT")))
        {
            return Err(Error::Invalid("MAPPING_FIXTURE_RATE_LIMIT"));
        }
    }
    let permit_after_attack = capability.core().check().is_ok();
    if !permit_after_attack {
        return Err(Error::Invalid("MAPPING_FIXTURE_PERMIT"));
    }
    let mut tiny = [0u8; 256];
    let retired = rx_work(&runtime, deadline, datagram.recv_from(&mut tiny))
        .expect_err("the retired control socket must refuse another read");
    if retired.kind() != std::io::ErrorKind::PermissionDenied
        || retired.to_string() != "NATIVE_MAPPING_SOCKET_EXHAUSTED"
    {
        return Err(Error::Invalid("MAPPING_FIXTURE_RETIRED"));
    }
    if default_budget {
        // Local retirement does not refill the shared byte bucket. Give the small sibling GET
        // 20ms of real refill after the burst, under the original deadline, rather than retrying
        // an exchange that happened to start with fewer bytes than its request needs.
        rx_work(&runtime, deadline, async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            Ok(())
        })?;
    }
    // A real same-permit HTTP GET of the existing descriptor: the shared capability still serves
    // authorized I/O after the local SSDP socket was retired. It is an old Upnp prototype tuple,
    // so the armed head rules only cover the attack and never this exchange.
    let descriptions_before = if default_budget {
        igd.facts.lock().unwrap().descriptions
    } else {
        0
    };
    let descriptor = rx_work(
        &runtime,
        deadline,
        factory.http(
            &binding,
            controlled::Purpose::Live,
            igd_descriptor_request(SocketAddrV4::new(*GATEWAY.ip(), GATEWAY_HTTP_PORT)),
            None,
        ),
    )
    .map_err(|_| Error::Invalid("MAPPING_FIXTURE_HTTP"))?;
    if descriptor.as_slice() != IGD_DESCRIPTOR.as_bytes()
        || igd.facts.lock().unwrap().descriptions == 0
    {
        return Err(Error::Invalid("MAPPING_FIXTURE_HTTP_DESCRIPTOR"));
    }
    let sibling_http = if default_budget {
        igd.facts
            .lock()
            .unwrap()
            .descriptions
            .saturating_sub(descriptions_before)
    } else {
        0
    };
    if default_budget && sibling_http != 1 {
        return Err(Error::Invalid("MAPPING_FIXTURE_HTTP_DESCRIPTOR"));
    }
    // Eight real shared slots: this datagram holds one, so seven more fill the grant and the next
    // reservation is refused by the shared capability itself.
    let core = capability.core();
    let mut leases = Vec::new();
    for _ in 0..7 {
        leases.push(core.acquire_connection()?);
    }
    let limit = match core.acquire_connection() {
        Ok(_) => return Err(Error::Invalid("MAPPING_FIXTURE_CONNECTION_LIMIT")),
        Err(error) => error,
    };
    if !matches!(limit, Error::Invalid("NATIVE_CONNECTION_LIMIT")) {
        return Err(Error::Invalid("MAPPING_FIXTURE_CONNECTION_LIMIT"));
    }
    drop(leases.pop());
    let recovered = core.acquire_connection()?;
    drop(recovered);
    drop(leases);
    // Closing the shared capability must keep refusing a new Factory and this Factory's datagram
    // and HTTP paths; the local retirement above is not a revocation proof on its own.
    core.close();
    match capability.core().check() {
        Err(Error::Invalid("NATIVE_CLOSED")) => {}
        _ => return Err(Error::Invalid("MAPPING_FIXTURE_REVOKE")),
    }
    match Factory::prepare(capability.clone(), &node.sockets[0], &binding, member, view) {
        Err(error) if rx_closed(&error) => {}
        _ => return Err(Error::Invalid("MAPPING_FIXTURE_REVOKE")),
    }
    match factory.datagram(
        &binding,
        controlled::Protocol::UpnpSsdp,
        controlled::Purpose::Live,
    ) {
        Err(error) if rx_closed(&error) => {}
        _ => return Err(Error::Invalid("MAPPING_FIXTURE_REVOKE")),
    }
    match rx_work(
        &runtime,
        deadline,
        factory.http(
            &binding,
            controlled::Purpose::Live,
            igd_descriptor_request(SocketAddrV4::new(*GATEWAY.ip(), GATEWAY_HTTP_PORT)),
            None,
        ),
    ) {
        Err(error) if rx_closed(&error) => {}
        _ => return Err(Error::Invalid("MAPPING_FIXTURE_REVOKE")),
    }
    // Cleanup has its own explicit bound, capped by the same work deadline, so it can never
    // extend the 20s work period or the outer 35s.
    let cleanup_deadline = deadline.min(Instant::now() + Duration::from_secs(5));
    rx_work(&runtime, cleanup_deadline, async {
        client
            .shutdown()
            .await
            .map_err(|_| io::Error::other("MAPPING_FIXTURE_SHUTDOWN"))
    })
    .map_err(|_| Error::Invalid("MAPPING_FIXTURE_SHUTDOWN"))?;
    // Unwind the real owners: the IGD fixture, the bound client, the datagram, the Node and the
    // runtime. The default case also checks local binds; the supervisor retains its independent
    // final OS witness for both cases.
    drop(datagram);
    drop(client);
    drop(factory);
    igd.join()?;
    drop(igd);
    drop(node);
    drop(runtime);
    if default_budget {
        // Plain UDP binds cannot coexist with the live non-reuse Native sockets. The IGD probe
        // separately checks both of its SSDP binds and its listening HTTP tuple after join/drop.
        drop(UdpSocket::bind(MESH)?);
        drop(UdpSocket::bind(control)?);
        if !igd_released(*GATEWAY.ip(), GATEWAY_HTTP_PORT) {
            return Err(Error::Invalid("MAPPING_FIXTURE_DEFAULT_RX_REBIND"));
        }
    }
    // The success line is emitted only after every bound work item, including cleanup, finished
    // inside the original deadline; no keys, tickets, cookies or payload bytes are printed.
    if Instant::now() >= deadline {
        return Err(Error::Invalid("MAPPING_FIXTURE_DEADLINE"));
    }
    if default_budget {
        eprintln!(
            "native_upnp_default_rx port={} armed=true profile=fixture-default max_connections={} \
             bytes_per_second={} control_per_second={} source={} packet_bytes={} \
             large_received={} large_accepted_bytes={} budget_rejected=1 burst_us={} \
             code=NATIVE_RATE_LIMIT scope_retired=true permit_alive={} sibling_http={} \
             connection_limit=true connection_recovered=true revoked=true resources_rebound=true",
            control.port(),
            limits.max_connections,
            limits.max_bytes_per_second,
            limits.control_objects_per_second,
            attack_source,
            DEFAULT_RX_PACKET_BYTES,
            large_received,
            large_accepted_bytes,
            burst_elapsed.as_micros(),
            permit_after_attack,
            sibling_http,
        );
    } else {
        eprintln!(
            "native_upnp_rx port={} armed=true attack_bytes={} sent=1 refused=true \
             code=NATIVE_RATE_LIMIT http=1 permit_after_attack=valid retired=true \
             connection_limit=true revoked=true",
            control.port(),
            RX_ATTACK_BYTES
        );
    }
    Ok(())
}

// ---- UPnP: a real SSDP responder and a minimal IGD over HTTP ----

const SSDP_MULTICAST: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);

/// The HTTP control surface the permit declares for this IGD fixture.
const GATEWAY_HTTP_PORT: u16 = 49_152;

/// The device description path the IGD fixture serves.
const IGD_DESCRIPTOR_PATH: &str = "/rootDesc.xml";

const IGD_DESCRIPTOR: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
<specVersion><major>1</major><minor>0</minor></specVersion>
<device>
<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<friendlyName>bee native fixture</friendlyName>
<manufacturer>bee</manufacturer>
<modelName>isolated fixture</modelName>
<UDN>uuid:bee-native-fixture</UDN>
<serviceList>
<service>
<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
<serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>
<controlURL>/ctl/IPConn</controlURL>
<eventSubURL>/evt/IPConn</eventSubURL>
<SCPDURL>/IPConn.xml</SCPDURL>
</service>
</serviceList>
</device>
</root>"#;

/// Actions every profile serves; the `AddAny` profile advertises one more.
const IGD_ACTIONS: &str = r#"
<action><name>GetExternalIPAddress</name><argumentList>
<argument><name>NewExternalIPAddress</name><direction>out</direction></argument>
</argumentList></action>
<action><name>AddPortMapping</name><argumentList>
<argument><name>NewRemoteHost</name><direction>in</direction></argument>
<argument><name>NewExternalPort</name><direction>in</direction></argument>
<argument><name>NewProtocol</name><direction>in</direction></argument>
<argument><name>NewInternalPort</name><direction>in</direction></argument>
<argument><name>NewInternalClient</name><direction>in</direction></argument>
<argument><name>NewEnabled</name><direction>in</direction></argument>
<argument><name>NewPortMappingDescription</name><direction>in</direction></argument>
<argument><name>NewLeaseDuration</name><direction>in</direction></argument>
</argumentList></action>
<action><name>DeletePortMapping</name><argumentList>
<argument><name>NewRemoteHost</name><direction>in</direction></argument>
<argument><name>NewExternalPort</name><direction>in</direction></argument>
<argument><name>NewProtocol</name><direction>in</direction></argument>
</argumentList></action>
<action><name>GetGenericPortMappingEntry</name><argumentList>
<argument><name>NewPortMappingIndex</name><direction>in</direction></argument>
<argument><name>NewRemoteHost</name><direction>out</direction></argument>
</argumentList></action>
"#;

/// The extra action an `AddAny` profile advertises; a `Basic` fixture makes the client fall back
/// to `AddPortMapping`. It is still served under the `WANIPConnection:1` type, so this is an action
/// subset and not IGDv2 compatibility evidence.
const ADD_ANY_ACTION: &str = r#"
<action><name>AddAnyPortMapping</name><argumentList>
<argument><name>NewRemoteHost</name><direction>in</direction></argument>
<argument><name>NewExternalPort</name><direction>in</direction></argument>
<argument><name>NewProtocol</name><direction>in</direction></argument>
<argument><name>NewInternalPort</name><direction>in</direction></argument>
<argument><name>NewInternalClient</name><direction>in</direction></argument>
<argument><name>NewEnabled</name><direction>in</direction></argument>
<argument><name>NewPortMappingDescription</name><direction>in</direction></argument>
<argument><name>NewLeaseDuration</name><direction>in</direction></argument>
<argument><name>NewReservedPort</name><direction>out</direction></argument>
</argumentList></action>
"#;

/// The SCPD of one profile: a `Basic` fixture has no `AddAnyPortMapping`.
fn schema(profile: Schema) -> String {
    let mut actions = IGD_ACTIONS.to_owned();
    if profile == Schema::AddAny {
        actions.push_str(ADD_ANY_ACTION);
    }
    format!(
        "<?xml version=\"1.0\"?>\n<scpd xmlns=\"urn:schemas-upnp-org:service-1-0\">\
         <specVersion><major>1</major><minor>0</minor></specVersion><actionList>{actions}\
         </actionList></scpd>"
    )
}

/// Which actions a fixture advertises.
///
/// Both profiles stay `InternetGatewayDevice:1` with `WANIPConnection:1`; only the extra action
/// differs, so neither claims IGDv2 conformance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Schema {
    /// `AddPortMapping` only, so the client has to fall back to it.
    Basic,
    /// Also `AddAnyPortMapping`, so the gateway chooses the port it reserves.
    AddAny,
}

/// One entry the fixture's IGD really holds for a `(remote host, external port, protocol)`.
struct Entry {
    remote_host: String,
    protocol: String,
    external: u16,
    internal_client: Ipv4Addr,
    internal_port: u16,
    enabled: bool,
    description: String,
    /// Lease the entry was registered with, echoed back by a scan.
    lease: u32,
    /// Wall-clock second the gateway drops the entry at; `None` is permanent.
    expires: Option<u64>,
}

impl Entry {
    fn key(&self) -> (String, u16, String) {
        (
            self.remote_host.clone(),
            self.external,
            self.protocol.clone(),
        )
    }

    fn tuple(&self) -> Tuple {
        Tuple {
            external: self.external,
            protocol: self.protocol.clone(),
            remote_host: self.remote_host.clone(),
            internal_client: self.internal_client,
            internal_port: self.internal_port,
        }
    }
}

/// The tuple one table write or removal really used, so a cleanup can be matched exactly.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Tuple {
    external: u16,
    protocol: String,
    remote_host: String,
    internal_client: Ipv4Addr,
    internal_port: u16,
}

/// The first external port this fixture's own allocator offers when a request suggests none.
const FIRST_RESERVED_PORT: u16 = 40_000;

/// Bound of the table: a full one refuses a new tuple with 728 and never evicts a live entry.
const TABLE_CAP: usize = 32;

/// A port another fixture role uses; the allocator never hands it out.
const SKIPPED_PORT: u16 = 47_818;

/// A zero lease is permanent; any other lease ends at the second it was registered plus its value.
fn lease_expiry(now: u64, lease: u32) -> Option<u64> {
    (lease != 0).then(|| now.saturating_add(u64::from(lease)))
}

/// The fixture's bounded port mapping table.
///
/// A scan, a delete and every count the run reads come from entries that really exist here, so the
/// post-Add enumeration the Native path depends on cannot be answered by a placeholder.
#[derive(Default)]
struct Ledger {
    entries: BTreeMap<(String, u16, String), Entry>,
    /// Tuples this table really accepted, in order; the run's `maps` comes from here.
    installed: Vec<Tuple>,
    /// Tuples a `DeletePortMapping` really removed; the run's `deletes` comes from here.
    removed: Vec<Tuple>,
}

impl Ledger {
    /// Drops every entry whose finite lease ran out; an expiry is a drop, not a delete.
    fn expire(&mut self, now: u64) {
        self.entries
            .retain(|_, entry| entry.expires.is_none_or(|end| now < end));
    }

    /// Records one Add of exactly the named tuple: the same tuple is a renewal, another is a 718.
    fn add(&mut self, entry: Entry) -> std::result::Result<(), (u16, &'static str)> {
        if entry.external == 0 {
            return Err((402, "InvalidArgs"));
        }
        if entry.external == SKIPPED_PORT {
            // Another fixture role owns this port, so it is never mapped even when asked for.
            return Err((718, "ConflictInMappingEntry"));
        }
        // A full table refuses a new tuple; a held one is only renewed and takes no new slot.
        if !self.entries.contains_key(&entry.key()) && self.entries.len() >= TABLE_CAP {
            return Err((728, "NoPortMapsAvailable"));
        }
        if let Some(existing) = self.entries.get(&entry.key())
            && (existing.internal_client != entry.internal_client
                || existing.internal_port != entry.internal_port
                || existing.description != entry.description)
        {
            return Err((718, "ConflictInMappingEntry"));
        }
        self.installed.push(entry.tuple());
        self.entries.insert(entry.key(), entry);
        Ok(())
    }

    /// Reserves the first free port above the suggestion and records it: the port the gateway
    /// really mapped, never the one the request asked for.
    fn add_any(
        &mut self,
        mut entry: Entry,
        suggested: Option<u16>,
    ) -> std::result::Result<u16, (u16, &'static str)> {
        if self.entries.len() >= TABLE_CAP {
            return Err((728, "NoPortMapsAvailable"));
        }
        let mut port = suggested
            .and_then(|port| port.checked_add(1))
            .unwrap_or(FIRST_RESERVED_PORT);
        while port == SKIPPED_PORT
            || self
                .entries
                .contains_key(&(entry.remote_host.clone(), port, entry.protocol.clone()))
        {
            port = port.checked_add(1).ok_or((728, "NoPortMapsAvailable"))?;
        }
        entry.external = port;
        self.add(entry)?;
        Ok(port)
    }

    /// The entry at `index` in the table's own order; anything past the end is out of range.
    fn entry(&self, index: u32) -> Option<&Entry> {
        self.entries.values().nth(usize::try_from(index).ok()?)
    }

    /// Removes exactly the tuple a Delete names; anything else stays where it is.
    fn delete(&mut self, remote_host: &str, external: u16, protocol: &str) -> bool {
        match self
            .entries
            .remove(&(remote_host.to_owned(), external, protocol.to_owned()))
        {
            Some(entry) => {
                self.removed.push(entry.tuple());
                true
            }
            None => false,
        }
    }
}

#[derive(Default)]
pub(super) struct IgdFacts {
    pub(super) searches: usize,
    pub(super) replies: usize,
    pub(super) queries: usize,
    pub(super) descriptions: usize,
    pub(super) schemas: usize,
    pub(super) actions: Vec<String>,
    /// The real table; `installed`/`removed` are what the run reports as `maps`/`deletes`.
    ledger: Ledger,
    pub(super) error: Option<&'static str>,
}

/// One IPv4 socket bound to exactly this tuple with `SO_REUSEADDR`.
///
/// `SO_REUSEADDR` lets a TCP listener reuse a `TIME_WAIT` socket of its own. For UDP it may also
/// let two sockets share a bind, so a successful bind here never proves that another owner
/// released the tuple. `SO_REUSEPORT` is deliberately never set.
fn reuse_socket(address: SocketAddrV4, socket_type: libc::c_int) -> Result<OwnedFd> {
    // SAFETY: a fresh descriptor is created here and immediately owned by the value returned.
    let fd = unsafe { libc::socket(libc::AF_INET, socket_type | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: the fd was just created above and is not owned anywhere else.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let one: libc::c_int = 1;
    // SAFETY: the fd is owned and the option value is a live int of the stated size.
    if unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            std::ptr::from_ref(&one).cast(),
            std::mem::size_of_val(&one) as libc::socklen_t,
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    let raw = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: address.port().to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(address.ip().octets()),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: the owned fd and a fully initialized sockaddr of the stated size.
    if unsafe {
        libc::bind(
            fd.as_raw_fd(),
            std::ptr::from_ref(&raw).cast(),
            std::mem::size_of_val(&raw) as libc::socklen_t,
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(fd)
}

/// One SSDP socket with the options a responder needs before bind.
fn ssdp_socket(address: SocketAddrV4) -> Result<UdpSocket> {
    Ok(UdpSocket::from(reuse_socket(address, libc::SOCK_DGRAM)?))
}

/// Rebinding evidence that an IGD fixture released the resources it really owned.
fn igd_released(host: Ipv4Addr, http: u16) -> bool {
    // Both SSDP sockets are probed with a plain bind: reuse on them would let a live one hide. The
    // probes are separate statements so the first socket is closed before the second binds.
    let wildcard = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 1900)).is_ok();
    let address = UdpSocket::bind(SocketAddrV4::new(host, 1900)).is_ok();
    // `SO_REUSEADDR` only skips a `TIME_WAIT` socket of a served connection, so an active listener
    // still fails the bind; `listen` proves the port can serve again.
    let http = reuse_socket(SocketAddrV4::new(host, http), libc::SOCK_STREAM).is_ok_and(|fd| {
        // SAFETY: fd is owned here and listen takes no pointer argument.
        (unsafe { libc::listen(fd.as_raw_fd(), 1) }) == 0
    });
    wildcard && address && http
}

pub(super) struct Igd {
    stop: Arc<AtomicBool>,
    pub(super) facts: Arc<Mutex<IgdFacts>>,
    /// The port the HTTP control surface really listens on.
    http: u16,
    tasks: Vec<JoinHandle<()>>,
}

impl Igd {
    /// Stops both fixture threads and reports a fixture-side protocol failure.
    pub(super) fn join(&mut self) -> Result<()> {
        self.stop.store(true, Ordering::Release);
        for task in self.tasks.drain(..) {
            let _ = task.join();
        }
        if let Some(error) = self.facts.lock().unwrap().error {
            return Err(Error::Invalid(error));
        }
        Ok(())
    }
}

impl Drop for Igd {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        for task in self.tasks.drain(..) {
            let _ = task.join();
        }
    }
}

impl Igd {
    /// Serves SSDP on the well known multicast group and the IGD control surface on TCP.
    pub(super) fn start(host: Ipv4Addr, http: u16, profile: Schema) -> Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let facts = Arc::new(Mutex::new(IgdFacts::default()));
        // Two sockets: one wildcard socket receives the group, and a reply socket bound to the
        // gateway address answers, so the reply really carries the gateway as its source.
        let ssdp = ssdp_socket(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 1900))?;
        // Join on the fixture's own address, so the group is bound to the interface under test.
        ssdp.join_multicast_v4(&SSDP_MULTICAST, &host)?;
        ssdp.set_read_timeout(Some(Duration::from_millis(50)))?;
        let replier = ssdp_socket(SocketAddrV4::new(host, 1900))?;
        let listener = std::net::TcpListener::bind((host, http))?;
        // The listener may have been asked for any free port; the search reply must name the real one.
        let http = listener.local_addr()?.port();
        // A blocking accept would keep the fixture thread alive after the test is done.
        listener.set_nonblocking(true)?;
        let schema = schema(profile);

        let (seen, recorded) = (stop.clone(), facts.clone());
        let ssdp_task = thread::spawn(move || {
            let mut buffer = [0u8; 1500];
            while !seen.load(Ordering::Acquire) {
                let (n, peer) = match ssdp.recv_from(&mut buffer) {
                    Ok(value) => value,
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => {
                        recorded.lock().unwrap().error = Some("ssdp receive");
                        break;
                    }
                };
                let request = String::from_utf8_lossy(&buffer[..n]);
                if !request.starts_with("M-SEARCH") {
                    continue;
                }
                recorded.lock().unwrap().searches += 1;
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: \
                     urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nUSN: \
                     uuid:bee-native-fixture::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
                     EXT:\r\nSERVER: Linux/1.0 UPnP/1.1 bee/0.1\r\nLOCATION: \
                     http://{host}:{http}/rootDesc.xml\r\n\r\n"
                );
                match replier.send_to(reply.as_bytes(), peer) {
                    Ok(_) => recorded.lock().unwrap().replies += 1,
                    Err(_) => recorded.lock().unwrap().error = Some("ssdp reply"),
                }
            }
        });

        let (seen, recorded) = (stop.clone(), facts.clone());
        let http_task = thread::spawn(move || {
            while !seen.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if let Err(_error) = serve_igd(stream, &recorded, host, &schema) {
                            recorded.lock().unwrap().error = Some("igd http");
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => {
                        recorded.lock().unwrap().error = Some("igd accept");
                        break;
                    }
                }
            }
        });

        Ok(Self {
            stop,
            facts,
            http,
            tasks: vec![ssdp_task, http_task],
        })
    }
}

/// Hard bounds on one fixture request; the SDK's own requests are far smaller.
const MAX_REQUEST_HEAD: usize = 8 * 1024;
const MAX_REQUEST_BODY: usize = 8 * 1024;
const OVERSIZED_HEAD: &str = "431 Request Header Fields Too Large";

/// Reads one request line inside `budget`, which it decrements.
///
/// `Ok(None)` is a closed connection; `Err` is a line that would exceed the budget, which the
/// caller refuses instead of parsing.
fn limited_line(
    reader: &mut impl std::io::BufRead,
    budget: &mut usize,
) -> std::io::Result<Option<String>> {
    use std::io::{BufRead, Read};
    let mut line = String::new();
    let read = reader.take(*budget as u64).read_line(&mut line)?;
    if read == 0 {
        return Ok(None);
    }
    if read >= *budget || !line.ends_with('\n') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "request line",
        ));
    }
    *budget -= read;
    Ok(Some(line))
}

/// Writes one HTTP response; the fixture never keeps a connection alive.
fn respond(
    stream: &mut std::net::TcpStream,
    status: &str,
    payload: &str,
    content_type: &str,
) -> Result<()> {
    use std::io::Write;
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}; charset=\"utf-8\"\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(payload.as_bytes())?;
    stream.flush()?;
    Ok(())
}

fn serve_igd(
    mut stream: std::net::TcpStream,
    facts: &Mutex<IgdFacts>,
    host: Ipv4Addr,
    schema: &str,
) -> Result<()> {
    use std::io::{BufReader, Read};
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut budget = MAX_REQUEST_HEAD;
    let request = match limited_line(&mut reader, &mut budget) {
        Ok(Some(line)) => line,
        Ok(None) => return Ok(()),
        Err(_) => return respond(&mut stream, OVERSIZED_HEAD, "", "text/plain"),
    };
    let mut target = request.split_whitespace().nth(1).unwrap_or("").to_string();
    let mut length = 0usize;
    loop {
        let line = match limited_line(&mut reader, &mut budget) {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(_) => return respond(&mut stream, OVERSIZED_HEAD, "", "text/plain"),
        };
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if let Some(value) = trimmed.to_ascii_lowercase().strip_prefix("content-length:") {
            length = value.trim().parse().unwrap_or(0);
        }
    }
    // Refused before the body is read into the fixture, so a declared length cannot allocate it.
    if length > MAX_REQUEST_BODY {
        return respond(&mut stream, "413 Payload Too Large", "", "text/plain");
    }
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body)?;
    let body = String::from_utf8_lossy(&body).to_string();
    if let Some(query) = target.find('?') {
        target.truncate(query);
    }
    let (status, payload, content_type) = match target.as_str() {
        "/rootDesc.xml" => {
            facts.lock().unwrap().descriptions += 1;
            ("200 OK", IGD_DESCRIPTOR.to_string(), "text/xml")
        }
        "/IPConn.xml" => {
            facts.lock().unwrap().schemas += 1;
            ("200 OK", schema.to_owned(), "text/xml")
        }
        "/ctl/IPConn" => {
            let (code, payload) = soap(body.as_bytes(), facts, host);
            (
                if code == 200 {
                    "200 OK"
                } else {
                    "500 Internal Server Error"
                },
                payload,
                "text/xml",
            )
        }
        _ => ("404 Not Found", String::new(), "text/plain"),
    };
    respond(&mut stream, status, &payload, content_type)
}

fn soap_envelope(inner: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?>\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>{inner}</s:Body>\
         </s:Envelope>"
    )
}

/// XML text escaping, so a value from the request cannot change the reply's shape.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

fn service_response(action: &str, inner: &str) -> String {
    soap_envelope(&format!(
        "<u:{action}Response xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">{inner}\
         </u:{action}Response>"
    ))
}

/// One decoded argument; a repeated one is unusable, so it reads as absent.
fn arg<'a>(message: &'a controlled::SoapMessage, name: &str) -> Option<&'a str> {
    message.field(name).ok().flatten().map(str::trim)
}

fn number(message: &controlled::SoapMessage, name: &str) -> Option<u16> {
    arg(message, name)?.parse().ok()
}

/// The Add tuple one request names; the fixture records exactly these values.
fn add_entry(message: &controlled::SoapMessage, now: u64) -> Option<Entry> {
    let lease = arg(message, "NewLeaseDuration")?.parse::<u32>().ok()?;
    Some(Entry {
        remote_host: arg(message, "NewRemoteHost").unwrap_or_default().to_owned(),
        protocol: arg(message, "NewProtocol")?.to_owned(),
        external: number(message, "NewExternalPort").unwrap_or(0),
        internal_client: arg(message, "NewInternalClient")?.parse().ok()?,
        internal_port: number(message, "NewInternalPort")?,
        // An IGD treats an absent `NewEnabled` as an enabled entry.
        enabled: arg(message, "NewEnabled") != Some("0"),
        description: arg(message, "NewPortMappingDescription")
            .unwrap_or_default()
            .to_owned(),
        lease,
        expires: lease_expiry(now, lease),
    })
}

/// Every field of one stored entry, so a scan cannot report a tuple the table does not hold.
fn entry_fields(entry: &Entry) -> String {
    format!(
        "<NewRemoteHost>{}</NewRemoteHost><NewExternalPort>{}</NewExternalPort>\
         <NewProtocol>{}</NewProtocol><NewInternalPort>{}</NewInternalPort>\
         <NewInternalClient>{}</NewInternalClient><NewEnabled>{}</NewEnabled>\
         <NewPortMappingDescription>{}</NewPortMappingDescription>\
         <NewLeaseDuration>{}</NewLeaseDuration>",
        escape(&entry.remote_host),
        entry.external,
        escape(&entry.protocol),
        entry.internal_port,
        entry.internal_client,
        u8::from(entry.enabled),
        escape(&entry.description),
        entry.lease,
    )
}

/// Answers one SOAP action from the fixture's own table and records what it really did.
fn soap(body: &[u8], facts: &Mutex<IgdFacts>, host: Ipv4Addr) -> (u16, String) {
    let mut state = facts.lock().unwrap();
    let Ok(message) = controlled::inspect_soap_request(body) else {
        state.error = Some("soap request");
        return (500, soap_envelope("<s:Fault/>"));
    };
    let action = message.action().to_owned();
    state.actions.push(action.clone());
    let Ok(now) = wall() else {
        state.error = Some("soap clock");
        return (500, soap_envelope("<s:Fault/>"));
    };
    match action.as_str() {
        "GetExternalIPAddress" => {
            state.queries += 1;
            let address = format!("<NewExternalIPAddress>{host}</NewExternalIPAddress>");
            (200, service_response("GetExternalIPAddress", &address))
        }
        "AddPortMapping" | "AddAnyPortMapping" => {
            let Some(entry) = add_entry(&message, now) else {
                // A malformed Add is a refusal, not a fixture failure.
                return (500, upnp_fault(402, "InvalidArgs"));
            };
            let result = if action == "AddAnyPortMapping" {
                // The reserved port is the one the table now holds, never the request value.
                state
                    .ledger
                    .add_any(entry, number(&message, "NewExternalPort"))
                    .map(|port| format!("<NewReservedPort>{port}</NewReservedPort>"))
            } else {
                state.ledger.add(entry).map(|()| String::new())
            };
            match result {
                Ok(inner) => (200, service_response(&action, &inner)),
                Err((code, description)) => (500, upnp_fault(code, description)),
            }
        }
        "DeletePortMapping" => {
            let (Some(external), Some(protocol)) = (
                number(&message, "NewExternalPort"),
                arg(&message, "NewProtocol"),
            ) else {
                return (500, upnp_fault(402, "InvalidArgs"));
            };
            let remote_host = arg(&message, "NewRemoteHost").unwrap_or_default();
            if state.ledger.delete(remote_host, external, protocol) {
                (200, service_response(&action, ""))
            } else {
                (500, upnp_fault(714, "NoSuchEntryInArray"))
            }
        }
        "GetGenericPortMappingEntry" => {
            state.ledger.expire(now);
            let Some(index) =
                arg(&message, "NewPortMappingIndex").and_then(|index| index.parse::<u32>().ok())
            else {
                return (500, upnp_fault(402, "InvalidArgs"));
            };
            match state.ledger.entry(index) {
                Some(entry) => (200, service_response(&action, &entry_fields(entry))),
                // An index past the last entry is the protocol's own "no such entry".
                None => (500, upnp_fault(713, "SpecifiedArrayIndexInvalid")),
            }
        }
        _ => {
            state.error = Some("unknown soap action");
            (500, soap_envelope("<s:Fault/>"))
        }
    }
}

fn upnp_fault(code: u16, description: &str) -> String {
    soap_envelope(&format!(
        "<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail>\
         <UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\"><errorCode>{code}</errorCode>\
         <errorDescription>{description}</errorDescription></UPnPError></detail></s:Fault>"
    ))
}

/// Drives the fixture with the same IGD client the native mapping uses, for both profiles, and
/// checks that a malformed or oversized request is refused by the gateway itself.
#[test]
fn upnp_fixture_answers_a_real_igd_client() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::Invalid("IGD_FIXTURE_RUNTIME"))?;
    for profile in [Schema::Basic, Schema::AddAny] {
        let igd = Igd::start(Ipv4Addr::LOCALHOST, 0, profile)?;
        let mut options = igd_next::SearchOptions::default();
        options.timeout = Some(Duration::from_secs(2));
        // Bind the search to the loopback so the multicast leaves through the fixture's interface,
        // and name that loopback as the trusted gateway: the client refuses an implicit one.
        options.bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        options.allowed_gateway_ips = vec![Ipv4Addr::LOCALHOST.into()];
        let discovered = runtime.block_on(igd_next::aio::tokio::search_gateway(options));
        let gateway = discovered.map_err(|_| Error::Invalid("IGD_FIXTURE_DISCOVERY"))?;
        let external = runtime
            .block_on(gateway.get_external_ip())
            .map_err(|_| Error::Invalid("IGD_FIXTURE_EXTERNAL_IP"))?;
        assert_eq!(external, std::net::IpAddr::V4(Ipv4Addr::LOCALHOST));
        let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 47817));
        let mapped = runtime
            .block_on(gateway.add_any_port(
                igd_next::PortMappingProtocol::UDP,
                local,
                60,
                "bee-fixture",
            ))
            .map_err(|_| Error::Invalid("IGD_FIXTURE_MAP"))?;
        assert_ne!(mapped, 0);
        // The post-Add enumeration the Native path needs now reads the entry the table holds.
        let entry = runtime
            .block_on(gateway.get_generic_port_mapping_entry(0))
            .map_err(|_| Error::Invalid("IGD_FIXTURE_ENTRY"))?;
        assert_eq!(
            (
                entry.external_port,
                entry.protocol,
                entry.internal_port,
                entry.internal_client.as_str(),
                entry.enabled,
                entry.port_mapping_description.as_str(),
                entry.lease_duration,
            ),
            (
                mapped,
                igd_next::PortMappingProtocol::UDP,
                47817,
                "127.0.0.1",
                true,
                "bee-fixture",
                60,
            ),
            "{profile:?} must report the entry it really holds"
        );
        runtime
            .block_on(gateway.remove_port(igd_next::PortMappingProtocol::UDP, mapped))
            .map_err(|_| Error::Invalid("IGD_FIXTURE_UNMAP"))?;
        assert!(
            runtime
                .block_on(gateway.get_generic_port_mapping_entry(0))
                .is_err(),
            "a deleted entry is out of range"
        );
        assert!(
            runtime
                .block_on(gateway.remove_port(igd_next::PortMappingProtocol::UDP, mapped))
                .is_err(),
            "a second delete of the same tuple must be refused"
        );
        // A malformed Add and an oversized body are answers of the gateway, not fixture failures;
        // neither may install an entry. The probe talks to the same fixture on purpose: a second
        // fixture in this process would answer the SSDP search of the client test as well.
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, igd.http);
        let incomplete = "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>\
                          <u:AddPortMapping xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">\
                          <NewExternalPort>49152</NewExternalPort></u:AddPortMapping></s:Body>\
                          </s:Envelope>";
        let refused = raw_request(address, incomplete)?;
        assert!(
            refused.starts_with("HTTP/1.1 500") && refused.contains("<errorCode>402</errorCode>"),
            "a malformed Add is refused with 402: {refused}"
        );
        let oversized = "x".repeat(MAX_REQUEST_BODY + 1);
        let refused = raw_request(address, &oversized)?;
        assert!(
            refused.starts_with("HTTP/1.1 413"),
            "an oversized body is refused before it is read: {refused}"
        );
        let facts = igd.facts.lock().unwrap();
        assert!(facts.error.is_none(), "fixture error {:?}", facts.error);
        assert!(facts.searches >= 1, "no SSDP search arrived");
        assert!(facts.descriptions >= 1, "device description was not read");
        assert!(facts.schemas >= 1, "service description was not read");
        assert!(
            facts.ledger.entries.is_empty(),
            "the deleted mapping left the table"
        );
        assert_eq!(facts.ledger.installed.len(), 1, "one Add reached the table");
        assert_eq!(facts.ledger.removed.len(), 1, "one Delete removed it");
    }
    Ok(())
}

/// One raw HTTP request the SDK would never build, so a refusal can be exercised directly.
///
/// A refused oversized body may be followed by a reset, so the reply is read until it stops
/// arriving instead of until EOF.
fn raw_request(address: SocketAddrV4, body: &str) -> Result<String> {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(address)?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    let request = format!(
        "POST /ctl/IPConn HTTP/1.1\r\nHost: {}\r\nSOAPAction: \
         \"urn:schemas-upnp-org:service:WANIPConnection:1#AddPortMapping\"\r\nContent-Type: \
         text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        address.ip(),
        body.len()
    );
    stream.write_all(request.as_bytes())?;
    let mut response = Vec::new();
    let mut chunk = [0u8; 512];
    while let Ok(read) = stream.read(&mut chunk) {
        if read == 0 || response.len() >= 4096 {
            break;
        }
        response.extend_from_slice(&chunk[..read]);
    }
    Ok(String::from_utf8_lossy(&response).to_string())
}

/// One entry this fixture's own client would register.
fn ours(external: u16, lease: u32, now: u64) -> Entry {
    Entry {
        remote_host: String::new(),
        protocol: "UDP".into(),
        external,
        internal_client: Ipv4Addr::new(11, 0, 0, 1),
        internal_port: 47_817,
        enabled: true,
        description: "pm-fixture".into(),
        lease,
        expires: lease_expiry(now, lease),
    }
}

/// An Add is only visible, deletable or counted when it really is in the table.
#[test]
fn igd_table_reports_and_deletes_only_entries_it_holds() {
    let now = 1_000;
    let mut ledger = Ledger::default();
    assert_eq!(ledger.add(ours(49_152, 60, now)), Ok(()));
    // The same tuple is a renewal of the same entry, not a second one.
    assert_eq!(ledger.add(ours(49_152, 60, now)), Ok(()));
    let entry = ledger.entry(0).expect("the installed tuple is enumerable");
    assert_eq!(
        (
            entry.external,
            entry.internal_port,
            entry.internal_client,
            entry.lease
        ),
        (49_152, 47_817, Ipv4Addr::new(11, 0, 0, 1), 60)
    );
    assert!(entry.enabled && entry.description == "pm-fixture");
    // An index past the table is the protocol's 713, so it can never be read as ownership.
    assert!(ledger.entry(1).is_none());
    assert!(ledger.delete("", 49_152, "UDP"));
    assert!(ledger.entry(0).is_none());
    // The tuple is gone, so a second delete is refused rather than counted twice.
    assert!(!ledger.delete("", 49_152, "UDP"));
    assert_eq!((ledger.installed.len(), ledger.removed.len()), (2, 1));
}

#[test]
fn igd_table_grants_a_reserved_port_and_keeps_foreign_entries() {
    let now = 2_000;
    let mut ledger = Ledger::default();
    let mut foreign = ours(49_152, 60, now);
    foreign.internal_client = Ipv4Addr::new(11, 0, 0, 9);
    foreign.description = "foreign".into();
    assert_eq!(ledger.add(foreign), Ok(()));
    // A suggestion the gateway cannot use is a hint: the port it reserves is its own.
    let granted = ledger
        .add_any(ours(0, 60, now), Some(49_152))
        .expect("the gateway finds another free port");
    assert_ne!(granted, 49_152);
    assert_eq!(
        ledger
            .entry(1)
            .map(|entry| (entry.external, entry.internal_port)),
        Some((granted, 47_817))
    );
    // The same port held by another client is a conflict, and the foreign entry stays.
    assert_eq!(
        ledger.add(ours(49_152, 60, now)),
        Err((718, "ConflictInMappingEntry"))
    );
    assert_eq!(
        ledger.entry(0).map(|entry| entry.description.as_str()),
        Some("foreign")
    );
    // A delete that names another protocol is not the entry that is there.
    assert!(!ledger.delete("", granted, "TCP"));
    assert_eq!(ledger.entry(1).map(|entry| entry.external), Some(granted));
    // Ports are per protocol: UDP and TCP may name the same external port.
    let mut tcp = ours(49_152, 60, now);
    tcp.protocol = "TCP".into();
    assert_eq!(ledger.add(tcp), Ok(()));
    // The remote host is part of the key, so the same external port may be held per remote host
    // and a delete that names another one does not match.
    let mut routed = ours(49_152, 60, now);
    routed.remote_host = "11.0.0.7".into();
    routed.description = "routed".into();
    assert_eq!(ledger.add(routed), Ok(()));
    assert!(!ledger.delete("11.0.0.8", 49_152, "UDP"));
    assert!(ledger.delete("11.0.0.7", 49_152, "UDP"));
    // The allocator steps over the port another fixture role owns, without ever handing it out.
    let skipped = ledger
        .add_any(ours(0, 60, now), Some(SKIPPED_PORT - 1))
        .expect("the gateway steps over the port another role owns");
    assert_eq!(skipped, SKIPPED_PORT + 1);
    assert!(
        !ledger
            .entries
            .contains_key(&(String::new(), SKIPPED_PORT, "UDP".to_owned())),
        "the skipped port is never recorded"
    );
    // An explicit request for it is refused instead of being mapped.
    assert_eq!(
        ledger.add(ours(SKIPPED_PORT, 60, now)),
        Err((718, "ConflictInMappingEntry"))
    );
}

#[test]
fn igd_table_drops_mappings_when_their_lease_ends() {
    let now = 3_000;
    let mut ledger = Ledger::default();
    assert_eq!(ledger.add(ours(51_000, 60, now)), Ok(()));
    assert_eq!(ledger.add(ours(51_001, 5, now)), Ok(()));
    // A zero lease is permanent, so no expiry ever drops it.
    assert_eq!(ledger.add(ours(51_002, 0, now)), Ok(()));
    // Identity, not position: dropping one entry shifts every later index.
    let held = |ledger: &Ledger, external: u16| {
        ledger
            .entries
            .values()
            .any(|entry| entry.external == external)
    };
    ledger.expire(now + 5);
    assert!(!held(&ledger, 51_001), "the 5s lease is really gone");
    assert!(held(&ledger, 51_000), "the 60s lease still holds");
    assert!(held(&ledger, 51_002), "a zero lease never expires");
    ledger.expire(now + 60);
    assert!(!held(&ledger, 51_000), "the 60s lease is gone at its end");
    assert!(held(&ledger, 51_002), "the permanent entry is still there");
    let permanent = ledger
        .entries
        .values()
        .find(|entry| entry.external == 51_002)
        .expect("the permanent entry remains");
    assert_eq!(permanent.lease, 0, "a zero lease stays zero");
    assert!(ledger.removed.is_empty(), "expiry is not a delete");
}

/// A full table refuses a new tuple with 728 and still renews the ones it holds.
#[test]
fn igd_table_refuses_new_entries_past_its_bound() {
    let now = 4_000;
    let mut ledger = Ledger::default();
    for port in 0..TABLE_CAP as u16 {
        assert_eq!(ledger.add(ours(50_000 + port, 60, now)), Ok(()));
    }
    assert_eq!(
        ledger.add(ours(51_000, 60, now)),
        Err((728, "NoPortMapsAvailable"))
    );
    assert_eq!(
        ledger.add_any(ours(0, 60, now), None),
        Err((728, "NoPortMapsAvailable"))
    );
    // A renewal of a held tuple takes no new slot, so a full table still accepts it.
    assert_eq!(ledger.add(ours(50_001, 60, now)), Ok(()));
    assert_eq!(
        ledger.entry(TABLE_CAP as u32).map(|entry| entry.external),
        None
    );
}
