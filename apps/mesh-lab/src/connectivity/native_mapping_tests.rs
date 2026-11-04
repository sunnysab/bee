//! Authorized isolated Native mapping cases. These are never ordinary test-suite passes.
use super::Scratch;
use crate::{
    Node,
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
use portmapper::controlled::{self, NatPmpRequestView, PcpRequestView};
use std::{
    collections::BTreeSet,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    os::fd::{AsRawFd, FromRawFd},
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

/// Drops this Node attributed to a mesh datagram from an endpoint its permit does not declare.
/// The forwarded probe is the only mesh-socket datagram in this fixture and its source is exactly
/// that undeclared endpoint, so the count is attributable to the probe.
fn undeclared_source_drops(node: &Node) -> u64 {
    node.stats
        .drop_reasons
        .get("NATIVE_ENDPOINT_DENIED")
        .copied()
        .unwrap_or(0)
}

fn fixture_limits() -> Limits {
    Limits {
        max_connections: 8,
        max_bytes_per_second: 1_048_576,
        control_objects_per_second: 32,
    }
}

#[test]
fn mapping_fixture_limits_stay_within_core_bounds() {
    let limits = fixture_limits();
    assert!(limits.max_connections > 0 && limits.max_connections <= 8);
    assert!(limits.max_bytes_per_second > 0 && limits.max_bytes_per_second <= 1_048_576);
    assert!(limits.control_objects_per_second > 0 && limits.control_objects_per_second <= 32);
}

fn permit(ids: &[Identity; 3], protocol: MappingProtocol) -> Result<HostPermit> {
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
            .zip([Host::Local, Host::Work, Host::Archlinux30])
            .map(|(id, host)| HostBinding {
                host,
                public_key: id.public(),
                group: Group::Local,
            })
            .collect(),
        interfaces: vec![Interface {
            name: "lo".into(),
            index,
            addresses: vec![(*MESH.ip()).into()],
        }],
        allowed_endpoints: vec![Endpoint {
            host: Host::Local,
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
        limits: fixture_limits(),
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

/// What the IGD fixture saw, in the same shape. `sources` counts SSDP searches.
fn igd_counts(igd: &Igd) -> (usize, usize, usize, usize, Option<&'static str>) {
    let facts = igd.facts.lock().unwrap();
    (
        facts.maps,
        facts.deletes,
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
    let capability = permit(&ids, protocol)?;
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
        .then(|| Igd::start(*GATEWAY.ip(), 49_152))
        .transpose()?;
    let scenario = (|| -> Result<(u64, u64, u64)> {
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
            let facts = fixture.facts.lock().unwrap();
            eprintln!(
                "upnp diagnostic searches={} replies={} descriptions={} schemas={} actions={:?} \
                 mappings={} maps={} deletes={} queries={} fixture_error={:?} node_observation={} \
                 node_scope={} error={error:?}",
                facts.searches,
                facts.replies,
                facts.descriptions,
                facts.schemas,
                facts.actions,
                facts.mappings.len(),
                facts.maps,
                facts.deletes,
                facts.queries,
                facts.error,
                node.port_mapping_observation().is_some(),
                node.native_mapping_snapshot_for_test()
                    .is_some_and(|s| s.mapping_scope.is_some()),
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
        Ok((a, b, cookie))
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
    let (maps, deletes, queries, sources, gateway_error) = seen;
    drop(wire);
    drop(igd);
    drop(runtime);
    let mesh_rebound = UdpSocket::bind(MESH);
    let gateway_rebound = UdpSocket::bind(GATEWAY);
    cleanup?;
    joined?;
    let (a, b, cookie) = scenario?;
    assert!(
        gateway_error.is_none(),
        "gateway protocol failure: {gateway_error:?}"
    );
    assert!(maps >= 2 && deletes >= 1);
    if protocol == MappingProtocol::NatPmp {
        assert!(queries >= 2);
    }
    assert!(
        mesh_rebound.is_ok() && gateway_rebound.is_ok(),
        "owned Mesh and gateway sockets must be released"
    );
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

// ---- UPnP: a real SSDP responder and a minimal IGD over HTTP ----

const SSDP_MULTICAST: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);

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

const IGD_SCHEMA: &str = r#"<?xml version="1.0"?>
<scpd xmlns="urn:schemas-upnp-org:service-1-0">
<specVersion><major>1</major><minor>0</minor></specVersion>
<actionList>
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
</actionList>
</scpd>"#;

#[derive(Default)]
pub(super) struct IgdFacts {
    pub(super) searches: usize,
    pub(super) replies: usize,
    pub(super) queries: usize,
    pub(super) descriptions: usize,
    pub(super) schemas: usize,
    pub(super) actions: Vec<String>,
    pub(super) mappings: std::collections::BTreeMap<u16, (u16, String)>,
    pub(super) maps: usize,
    pub(super) deletes: usize,
    pub(super) error: Option<&'static str>,
}

/// One SSDP socket with the options a responder needs before bind.
fn ssdp_socket(address: SocketAddrV4) -> Result<UdpSocket> {
    // SAFETY: a fresh datagram fd is created and immediately owned by the UdpSocket below.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: the fd was just created above and is not owned anywhere else.
    let socket = unsafe { UdpSocket::from_raw_fd(fd) };
    let one: libc::c_int = 1;
    // SAFETY: the fd is owned and the option value is a live int of the stated size.
    if unsafe {
        libc::setsockopt(
            fd,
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
            fd,
            std::ptr::from_ref(&raw).cast(),
            std::mem::size_of_val(&raw) as libc::socklen_t,
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(socket)
}

pub(super) struct Igd {
    stop: Arc<AtomicBool>,
    pub(super) facts: Arc<Mutex<IgdFacts>>,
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
    pub(super) fn start(host: Ipv4Addr, http: u16) -> Result<Self> {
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
                        if let Err(_error) = serve_igd(stream, &recorded, host) {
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
            tasks: vec![ssdp_task, http_task],
        })
    }
}

fn serve_igd(
    mut stream: std::net::TcpStream,
    facts: &Mutex<IgdFacts>,
    host: Ipv4Addr,
) -> Result<()> {
    use std::io::{BufRead, BufReader, Read, Write};
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut target = line.split_whitespace().nth(1).unwrap_or("").to_string();
    let mut length = 0usize;
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if let Some(value) = trimmed.to_ascii_lowercase().strip_prefix("content-length:") {
            length = value.trim().parse().unwrap_or(0);
        }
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
            ("200 OK", IGD_SCHEMA.to_string(), "text/xml")
        }
        "/ctl/IPConn" => {
            let (code, payload) = soap(&body, facts, host);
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

fn tag_text(body: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = body.find(&open)? + open.len();
    let end = body[start..].find(&close)? + start;
    Some(body[start..end].trim().to_string())
}

fn soap_envelope(inner: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?>\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>{inner}</s:Body>\
         </s:Envelope>"
    )
}

/// Answers one SOAP action and records what the fixture itself saw.
fn soap(body: &str, facts: &Mutex<IgdFacts>, host: Ipv4Addr) -> (u16, String) {
    let mut state = facts.lock().unwrap();
    let action = if body.contains("AddPortMapping") {
        "AddPortMapping"
    } else if body.contains("DeletePortMapping") {
        "DeletePortMapping"
    } else if body.contains("GetGenericPortMappingEntry") {
        "GetGenericPortMappingEntry"
    } else if body.contains("GetExternalIPAddress") {
        "GetExternalIPAddress"
    } else {
        state.error = Some("unknown soap action");
        return (500, soap_envelope("<s:Fault/>"));
    };
    state.actions.push(action.to_string());
    if action == "GetExternalIPAddress" {
        state.queries += 1;
    }
    match action {
        "GetExternalIPAddress" => (
            200,
            soap_envelope(&format!(
                "<u:GetExternalIPAddressResponse xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">\
                 <NewExternalIPAddress>{host}</NewExternalIPAddress>\
                 </u:GetExternalIPAddressResponse>"
            )),
        ),
        "AddPortMapping" => {
            let (Some(external), Some(internal)) = (
                tag_text(body, "NewExternalPort").and_then(|v| v.parse().ok()),
                tag_text(body, "NewInternalPort").and_then(|v| v.parse().ok()),
            ) else {
                state.error = Some("add without ports");
                return (500, soap_envelope("<s:Fault/>"));
            };
            let description = tag_text(body, "NewPortMappingDescription").unwrap_or_default();
            state.mappings.insert(external, (internal, description));
            state.maps += 1;
            (
                200,
                soap_envelope(
                    "<u:AddPortMappingResponse xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\"/>",
                ),
            )
        }
        "DeletePortMapping" => {
            let Some(external) = tag_text(body, "NewExternalPort").and_then(|v| v.parse().ok())
            else {
                state.error = Some("delete without port");
                return (500, soap_envelope("<s:Fault/>"));
            };
            if state.mappings.remove(&external).is_some() {
                state.deletes += 1;
                (
                    200,
                    soap_envelope(
                        "<u:DeletePortMappingResponse xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\"/>",
                    ),
                )
            } else {
                (500, upnp_fault(714, "NoSuchEntryInArray"))
            }
        }
        // The fixture keeps an empty table, so the first index is already out of range.
        _ => (500, upnp_fault(713, "SpecifiedArrayIndexInvalid")),
    }
}

fn upnp_fault(code: u16, description: &str) -> String {
    soap_envelope(&format!(
        "<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail>\
         <UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\"><errorCode>{code}</errorCode>\
         <errorDescription>{description}</errorDescription></UPnPError></detail></s:Fault>"
    ))
}

/// Drives the fixture with the same IGD client the native mapping uses.
#[test]
fn upnp_fixture_answers_a_real_igd_client() -> Result<()> {
    let igd = Igd::start(Ipv4Addr::LOCALHOST, 0)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::Invalid("IGD_FIXTURE_RUNTIME"))?;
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
            3600,
            "bee-fixture",
        ))
        .map_err(|_| Error::Invalid("IGD_FIXTURE_MAP"))?;
    assert_ne!(mapped, 0);
    runtime
        .block_on(gateway.remove_port(igd_next::PortMappingProtocol::UDP, mapped))
        .map_err(|_| Error::Invalid("IGD_FIXTURE_UNMAP"))?;
    let facts = igd.facts.lock().unwrap();
    assert!(facts.error.is_none(), "fixture error {:?}", facts.error);
    assert!(facts.searches >= 1, "no SSDP search arrived");
    assert!(facts.descriptions >= 1, "device description was not read");
    assert!(facts.schemas >= 1, "service description was not read");
    assert!(facts.mappings.is_empty(), "mapping was not deleted");
    assert_eq!(facts.deletes, 1, "delete was not observed");
    Ok(())
}
