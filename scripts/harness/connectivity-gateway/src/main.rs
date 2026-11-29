//! The real Node's own UDP socket against one owned miniupnpd fixture.
//!
//! `pcp|nat-pmp|upnp|node` map once, `staged renew` reports a real gateway-scheduled renewal,
//! `staged restart` keeps watching while the caller really restarts the router, `staged ports` lets
//! the caller occupy the port first, and `mismatch` records refused bindings. Legacy verbs print a
//! final JSON answer (staged verbs also emit barriers) and exit 0 once it is produced, so a refused
//! mapping remains readable data. Only a broken fixture invariant is an error. Mapping-only
//! answers remain `unknown`. `owned-node` additionally drives real authenticated DATA in a
//! private three-namespace WAN fixture, without promoting mapping observations to Verified.
//! `preferred-node` only controls local bind/enable stages while the SDK renews on its real timer.
use mesh_core::{
    identity::{Identity, Trust, node_id},
    transport::NetScope,
};
use mesh_lab::{Limits, Node};
use portmapper::{Client, Config, GatewayBinding, Protocol};
use serde_json::{Value, json};
use std::{
    error::Error,
    io::{BufRead, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    num::NonZeroU16,
    time::{Duration, Instant},
};

const LOCAL: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
/// Upper bound for one mapping answer.
const MAPPING_BOUND: Duration = Duration::from_secs(10);
/// Grants outside this explicit fixture budget are reported, never shortened or simulated.
const MAX_LEASE_SECONDS: u64 = 180;
const RECOVERY_BOUND: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(20);
const SECOND_LOCAL: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 3);
const OWNED_WAN: Ipv4Addr = Ipv4Addr::new(172, 31, 254, 1);
const WITNESS: Ipv4Addr = Ipv4Addr::new(172, 31, 254, 2);
const OWNED_PORT: u16 = 47880;
const WITNESS_PORT: u16 = 47881;
const OWNED_BOUND: Duration = Duration::from_secs(100);
const PREFERRED_BOUND: Duration = Duration::from_secs(MAX_LEASE_SECONDS + 90);

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let verb = args
        .first()
        .map(String::as_str)
        .ok_or("EXPECTED_PROTOCOL_LOCAL_GATEWAY_INTERFACE")?;
    let rest = &args[1..];
    let answer = match verb {
        "pcp" | "nat-pmp" | "upnp" | "node" => {
            if rest.len() != 3 {
                return Err("EXPECTED_LOCAL_GATEWAY_INTERFACE".into());
            }
            let (local, gateway, interface) = endpoints(rest)?;
            if verb == "node" {
                map_with_node(local, gateway, interface).await?
            } else {
                map_with_client(verb, local, gateway, interface).await?
            }
        }
        "staged" => {
            if rest.len() != 4 {
                return Err("EXPECTED_MODE_LOCAL_GATEWAY_INTERFACE".into());
            }
            let (local, gateway, interface) = endpoints(&rest[1..])?;
            staged(rest[0].as_str(), local, gateway, interface).await?
        }
        "owned-node" | "preferred-node" | "owned-protocol-node" => {
            if rest.len() != 1 {
                return Err("EXPECTED_OWNED_NODE_ROLE".into());
            }
            owned_node(
                &rest[0],
                verb == "preferred-node",
                verb == "owned-protocol-node",
            )
            .await?
        }
        "mismatch" => {
            if rest.len() != 5 {
                return Err("EXPECTED_LOCAL_GATEWAY_INTERFACE_AND_REFUSALS".into());
            }
            let (local, gateway, interface) = endpoints(&rest[..3])?;
            mismatch(
                local,
                gateway,
                interface,
                rest[3].as_str(),
                rest[4].parse()?,
            )
            .await?
        }
        _ => return Err("BAD_PROTOCOL".into()),
    };
    emit(&answer);
    Ok(())
}

fn emit(value: &Value) {
    println!("{value}");
    let _ = std::io::stdout().flush();
}

/// Waits for the driver's own line, so a stage and the action it describes cannot race.
fn barrier() -> Result<(), Box<dyn Error>> {
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line)? == 0 || line.trim().is_empty() {
        return Err("BARRIER_INPUT_CLOSED".into());
    }
    Ok(())
}

/// Both entry points require the caller's exact owned namespace token.
fn owned_namespace() -> Result<(), Box<dyn Error>> {
    let uid_map = std::fs::read_to_string("/proc/self/uid_map")?;
    let map: Vec<&str> = uid_map.split_whitespace().collect();
    let netns = std::fs::read_link("/proc/self/ns/net")?
        .to_string_lossy()
        .into_owned();
    if map.len() != 3
        || map[0] != "0"
        || map[2] != "1"
        || std::env::var("BEE_CONNECTIVITY_FIXTURE_NETNS")? != netns
    {
        return Err("OWNED_GATEWAY_FIXTURE_REQUIRED".into());
    }
    Ok(())
}

/// The legacy verbs retain their original single-address allowlist.
fn endpoints(args: &[String]) -> Result<(Ipv4Addr, Ipv4Addr, &str), Box<dyn Error>> {
    let local: Ipv4Addr = args[0].parse()?;
    let gateway: Ipv4Addr = args[1].parse()?;
    owned_namespace()?;
    if local != LOCAL || gateway != GATEWAY {
        return Err("OWNED_GATEWAY_FIXTURE_REQUIRED".into());
    }
    Ok((local, gateway, args[2].as_str()))
}

fn binding(local: Ipv4Addr, gateway: Ipv4Addr, interface: &str) -> GatewayBinding {
    GatewayBinding {
        local_addr: local,
        gateway_addr: gateway,
        interface: interface.to_string(),
    }
}

fn node(local: Ipv4Addr) -> Result<Node, Box<dyn Error>> {
    let identity = Identity::generate()?;
    let mut trust = Trust::new([0x6a; 32]);
    trust.add(identity.public(), false, true);
    Ok(Node::bind_in_scope(
        identity,
        trust,
        &[SocketAddr::new(IpAddr::V4(local), 0)],
        NetScope::IsolatedLab,
        Limits::default(),
    )?)
}

fn wall() -> Result<u64, Box<dyn Error>> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs())
}

/// One published observation, rendered without naming the production type here.
#[derive(Clone)]
struct Seen {
    generation: u64,
    local: SocketAddrV4,
    external: SocketAddrV4,
    protocol: String,
    lease_seconds: Option<u64>,
    observed_ms: u64,
    validation_deadline_ms: u64,
}

impl Seen {
    fn json(&self) -> Value {
        json!({
            "generation": self.generation,
            "local": self.local.to_string(),
            "external": self.external.to_string(),
            "protocol": self.protocol,
            "lease_seconds": self.lease_seconds,
            "observed_ms": self.observed_ms,
            "validation_deadline_ms": self.validation_deadline_ms,
            "reachability": "unknown",
        })
    }
}

fn seen(node: &Node) -> Option<Seen> {
    let observation = node.port_mapping_observation()?;
    Some(Seen {
        generation: observation.generation,
        local: observation.local,
        external: observation.external,
        protocol: observation
            .protocol
            .map_or("None".to_string(), |value| format!("{value:?}")),
        lease_seconds: observation.lease.map(|value| value.as_secs()),
        observed_ms: observation.observed_ms,
        validation_deadline_ms: observation.validation_deadline_ms,
    })
}

/// Drives the Node's tick until it publishes something newer than `after_observed_ms`.
///
/// The wait is bounded from this call, so a stage paid for before it cannot eat its budget.
async fn wait_seen(
    node: &mut Node,
    base_wall: u64,
    started: Instant,
    bound: Duration,
    after_observed_ms: Option<u64>,
) -> Result<Option<Seen>, mesh_core::Error> {
    let since = Instant::now();
    loop {
        let elapsed = started.elapsed();
        node.poll(
            base_wall.saturating_add(elapsed.as_secs()),
            elapsed.as_millis() as u64,
        )?;
        if let Some(current) = seen(node)
            && !after_observed_ms.is_some_and(|after| current.observed_ms <= after)
        {
            return Ok(Some(current));
        }
        if since.elapsed() >= bound {
            return Ok(None);
        }
        tokio::time::sleep(POLL).await;
    }
}

/// Drives the Node's tick until the old answer ended and, when it comes back, reports both.
///
/// Nothing here waits on the caller, so the Node's own lease timers keep running while the router
/// is restarted underneath it: a renewal that cannot succeed and a mapping re-created afterwards
/// both show up as data instead of a pause.
async fn wait_withdrawal(
    node: &mut Node,
    base_wall: u64,
    started: Instant,
    first: &Seen,
    bound: Duration,
) -> Result<(bool, Option<Seen>), mesh_core::Error> {
    let since = Instant::now();
    let mut sampled = false;
    loop {
        let elapsed = started.elapsed();
        node.poll(
            base_wall.saturating_add(elapsed.as_secs()),
            elapsed.as_millis() as u64,
        )?;
        match seen(node) {
            None if !sampled => {
                sampled = true;
                emit(&json!({"stage": "withdrawn", "elapsed_ms": elapsed.as_millis() as u64}));
            }
            Some(current) if sampled && current.observed_ms > first.observed_ms => {
                return Ok((sampled, Some(current)));
            }
            _ => {}
        }
        if since.elapsed() >= bound {
            return Ok((sampled, None));
        }
        tokio::time::sleep(POLL).await;
    }
}

/// One mapping through the out-of-band client, which never touches a Node socket.
async fn map_with_client(
    protocol: &str,
    local: Ipv4Addr,
    gateway: Ipv4Addr,
    interface: &str,
) -> Result<Value, Box<dyn Error>> {
    let node = node(local)?;
    let actual = node.addresses()?[0];
    let mesh_port = NonZeroU16::new(actual.port()).ok_or("NODE_SOCKET_NOT_BOUND")?;
    let client = Client::new_bound(
        Config {
            enable_upnp: protocol == "upnp",
            enable_pcp: protocol == "pcp",
            enable_nat_pmp: protocol == "nat-pmp",
            protocol: Protocol::Udp,
        },
        binding(local, gateway, interface),
    )?;
    let mut watcher = client.watch_mapping_info();
    client.update_local_port(mesh_port);
    let started = Instant::now();
    let result = tokio::time::timeout(MAPPING_BOUND, async {
        loop {
            let value = watcher.borrow_and_update().clone();
            if value.is_some() {
                return Ok::<_, tokio::sync::watch::error::RecvError>(value);
            }
            watcher.changed().await?;
        }
    })
    .await;
    let shutdown = client.shutdown().await;
    let mapping = match result {
        Ok(value) => value?,
        Err(_) => None,
    };
    shutdown?;
    let cleared = watcher.borrow().is_none();
    if let Some(mapping) = &mapping
        && (SocketAddr::V4(mapping.local) != actual || !cleared)
    {
        return Err("SOCKET_OR_SHUTDOWN_MISMATCH".into());
    }
    Ok(json!({
        "status": if mapping.is_some() { "PASS_COMPONENT" } else { "NO_MAPPING" },
        "mapping_error": if mapping.is_none() { Some("MAPPING_DEADLINE_EXCEEDED") } else { None },
        "mapping_bound_ms": MAPPING_BOUND.as_millis() as u64,
        "requested_protocol": protocol,
        "mapping_obtained": mapping.is_some(),
        "mesh_socket_bound": true,
        "mesh_protocol_tested": false,
        "node_lifecycle_tested": false,
        "local": actual.to_string(),
        "external": mapping.as_ref().map(|value| value.external.to_string()),
        "actual_protocol": mapping.as_ref().map(|value| format!("{:?}", value.protocol)),
        "lease_seconds": mapping
            .as_ref()
            .and_then(|value| value.lease.map(|lease| lease.as_secs())),
        "shutdown_confirmed": true,
        "observation_cleared": cleared,
        "elapsed_ms": started.elapsed().as_millis() as u64,
        "reachability": "unknown",
        "public_deployment_allowed": false,
        "controlled_public_relay_test_allowed": false,
    }))
}

/// One mapping of this Node's only bound socket, through the production lifecycle.
async fn map_with_node(
    local: Ipv4Addr,
    gateway: Ipv4Addr,
    interface: &str,
) -> Result<Value, Box<dyn Error>> {
    let mut node = node(local)?;
    let actual = node.addresses()?[0];
    let base_wall = wall()?;
    let started = Instant::now();
    node.enable_port_mapping(
        binding(local, gateway, interface),
        &tokio::runtime::Handle::current(),
    )?;
    let observation = wait_seen(&mut node, base_wall, started, MAPPING_BOUND, None).await?;
    let shutdown = node.disable_port_mapping().await;
    let cleared = node.port_mapping_observation().is_none();
    shutdown?;
    if let Some(value) = &observation
        && SocketAddr::V4(value.local) != actual
    {
        return Err("NODE_LIFECYCLE_OR_SOCKET_MISMATCH".into());
    }
    Ok(json!({
        "status": if observation.is_some() { "PASS_NODE_LIFECYCLE_COMPONENT" } else { "NO_MAPPING" },
        "mapping_error": if observation.is_none() { Some("NODE_MAPPING_DEADLINE_EXCEEDED") } else { None },
        "mapping_bound_ms": MAPPING_BOUND.as_millis() as u64,
        "requested_protocol": "node",
        "mapping_obtained": observation.is_some(),
        "observation": observation.as_ref().map(Seen::json),
        "mesh_socket_bound": true,
        "mesh_protocol_tested": false,
        "node_lifecycle_tested": true,
        "local": actual.to_string(),
        "external": observation.as_ref().map(|value| value.external.to_string()),
        "actual_protocol": observation.as_ref().map(|value| value.protocol.clone()),
        "lease_seconds": observation.as_ref().and_then(|value| value.lease_seconds),
        "shutdown_confirmed": true,
        "observation_cleared": cleared,
        "elapsed_ms": started.elapsed().as_millis() as u64,
        "reachability": "unknown",
        "public_deployment_allowed": false,
        "controlled_public_relay_test_allowed": false,
    }))
}

fn confirmed_lease(lease: Option<u64>) -> Option<Duration> {
    lease
        .filter(|seconds| (1..=MAX_LEASE_SECONDS).contains(seconds))
        .map(Duration::from_secs)
}

/// Several real observations of one slot: a renewal, a granted port and a router restart.
async fn staged(
    mode: &str,
    local: Ipv4Addr,
    gateway: Ipv4Addr,
    interface: &str,
) -> Result<Value, Box<dyn Error>> {
    if !matches!(mode, "renew" | "ports" | "restart") {
        return Err("BAD_STAGED_MODE".into());
    }
    let mut node = node(local)?;
    let actual = node.addresses()?[0];
    let base_wall = wall()?;
    let started = Instant::now();
    if mode == "ports" {
        // The caller occupies this port on the WAN side before the gateway is asked for it.
        emit(&json!({"stage": "bound", "local": actual.to_string()}));
        barrier()?;
    }
    node.enable_port_mapping(
        binding(local, gateway, interface),
        &tokio::runtime::Handle::current(),
    )?;
    let first = wait_seen(&mut node, base_wall, started, MAPPING_BOUND, None).await?;
    let mut answer = match first {
        None => json!({
            "status": "NO_MAPPING", "mode": mode, "mapping_obtained": false,
            "mapping_error": "NODE_MAPPING_DEADLINE_EXCEEDED",
            "mapping_bound_ms": MAPPING_BOUND.as_millis() as u64,
            "first": Value::Null, "renewal": Value::Null,
            "withdrawn": Value::Null, "recovered": Value::Null,
        }),
        Some(first)
            if mode != "ports"
                && (!matches!(first.protocol.as_str(), "Pcp" | "NatPmp")
                    || confirmed_lease(first.lease_seconds).is_none()) =>
        {
            json!({
                "status": "NODE_LEASE_OUTSIDE_BUDGET", "mode": mode,
                "mapping_obtained": true, "first": first.json(),
                "renewal": Value::Null, "withdrawn": Value::Null, "recovered": Value::Null,
            })
        }
        Some(first) if mode == "renew" => {
            // A renewal republishes the same external port under a newer local observation.
            let renewal = wait_seen(
                &mut node,
                base_wall,
                started,
                confirmed_lease(first.lease_seconds).ok_or("NODE_LEASE_UNCONFIRMED")?
                    + RECOVERY_BOUND,
                Some(first.observed_ms),
            )
            .await?;
            json!({
                "status": if renewal.is_some() { "PASS_RENEWED" } else { "NOT_RENEWED" },
                "mode": mode, "mapping_obtained": true, "first": first.json(),
                "renewal": renewal.as_ref().map(Seen::json),
                "renewal_elapsed_ms": renewal
                    .as_ref()
                    .map(|value| value.observed_ms.saturating_sub(first.observed_ms)),
                "withdrawn": Value::Null, "recovered": Value::Null,
            })
        }
        Some(first) if mode == "ports" => json!({
            "status": "PASS_MAPPED_OBSERVATION", "mode": mode, "mapping_obtained": true,
            "first": first.json(), "renewal": Value::Null,
            "withdrawn": Value::Null, "recovered": Value::Null,
        }),
        Some(first) => {
            // The caller restarts the router now: the old answer must not survive it.
            emit(&json!({"stage": "mapped", "first": first.json()}));
            let bound = confirmed_lease(first.lease_seconds).ok_or("NODE_LEASE_UNCONFIRMED")?
                + RECOVERY_BOUND;
            let (withdrawn, recovered) =
                wait_withdrawal(&mut node, base_wall, started, &first, bound).await?;
            // The driver restarts only after a sampled empty observation, not a guessed timer.
            let evidence = if withdrawn { "sampled" } else { "none" };
            let status = match (&recovered, evidence) {
                (Some(_), "none") => "REFRESHED_WITHOUT_WITHDRAWAL",
                (Some(_), _) => "PASS_RECOVERED",
                (None, "none") => "OLD_OBSERVATION_SURVIVED",
                (None, _) => "WITHDRAWN_NOT_RECOVERED",
            };
            json!({
                "status": status, "mode": mode, "mapping_obtained": true, "first": first.json(),
                "renewal": Value::Null, "withdrawn": withdrawn,
                "withdrawn_evidence": evidence, "recovered": recovered.is_some(),
                "recovered_after_mapping_ms": recovered
                    .as_ref()
                    .map(|value| value.observed_ms.saturating_sub(first.observed_ms)),
                "recovery": recovered.as_ref().map(Seen::json),
            })
        }
    };
    let shutdown = node.disable_port_mapping().await;
    let cleared = node.port_mapping_observation().is_none();
    shutdown?;
    if let Some(object) = answer.as_object_mut() {
        object.insert("observation_cleared".to_string(), json!(cleared));
        object.insert("mesh_socket_bound".to_string(), json!(true));
        object.insert("mesh_protocol_tested".to_string(), json!(false));
        object.insert("node_lifecycle_tested".to_string(), json!(true));
        object.insert("reachability".to_string(), json!("unknown"));
        object.insert("public_deployment_allowed".to_string(), json!(false));
        object.insert(
            "controlled_public_relay_test_allowed".to_string(),
            json!(false),
        );
    }
    Ok(answer)
}

/// Records what a wrong interface, a foreign gateway and an unspecified address really do.
async fn mismatch(
    local: Ipv4Addr,
    gateway: Ipv4Addr,
    interface: &str,
    bad_interface: &str,
    bad_gateway: Ipv4Addr,
) -> Result<Value, Box<dyn Error>> {
    let mut node = node(local)?;
    let base_wall = wall()?;
    let started = Instant::now();
    let candidates = [
        ("missing_interface", binding(local, gateway, bad_interface)),
        ("wrong_gateway", binding(local, bad_gateway, interface)),
        (
            "unspecified_local",
            binding(Ipv4Addr::UNSPECIFIED, gateway, interface),
        ),
    ];
    let mut attempts = Vec::new();
    for (name, candidate) in candidates {
        let record = match node.enable_port_mapping(candidate, &tokio::runtime::Handle::current()) {
            Err(error) => json!({"attempt": name, "enabled": false, "error": error.to_string()}),
            Ok(()) => {
                let observation =
                    wait_seen(&mut node, base_wall, started, MAPPING_BOUND, None).await?;
                let shutdown = node.disable_port_mapping().await;
                let cleared = node.port_mapping_observation().is_none();
                shutdown?;
                json!({
                    "attempt": name, "enabled": true,
                    "mapping_obtained": observation.is_some(),
                    "mapping_error": if observation.is_none() {
                        Some("BOUND_GATEWAY_MAPPING_DEADLINE_EXCEEDED")
                    } else { None },
                    "observation": observation.as_ref().map(Seen::json),
                    "observation_cleared": cleared,
                })
            }
        };
        attempts.push(record);
    }
    Ok(json!({
        "status": "PASS_MISMATCH_RECORDED",
        "attempts": attempts,
        "mesh_socket_bound": true,
        "mesh_protocol_tested": false,
        "reachability": "unknown",
        "public_deployment_allowed": false,
        "controlled_public_relay_test_allowed": false,
    }))
}

/// A single actual socket, never an arbitrary first address from a multi-socket Node.
fn owned_socket(addresses: &[SocketAddr], expected: SocketAddrV4) -> Result<(), Box<dyn Error>> {
    if addresses != [SocketAddr::V4(expected)] || expected.port() == 0 {
        return Err("OWNED_NODE_SOCKET_MISMATCH".into());
    }
    Ok(())
}

fn owned_address(role: &str) -> Result<SocketAddrV4, Box<dyn Error>> {
    match role {
        "a" => Ok(SocketAddrV4::new(LOCAL, OWNED_PORT)),
        "b" => Ok(SocketAddrV4::new(SECOND_LOCAL, OWNED_PORT)),
        "witness" => Ok(SocketAddrV4::new(WITNESS, WITNESS_PORT)),
        _ => Err("BAD_OWNED_NODE_ROLE".into()),
    }
}

fn owned_peer_address(role: &str, peer: &str, address: SocketAddrV4) -> bool {
    if role == "witness" {
        matches!(peer, "a" | "b") && *address.ip() == OWNED_WAN && address.port() >= 1024
    } else if peer == "witness" {
        address == SocketAddrV4::new(WITNESS, WITNESS_PORT)
    } else {
        matches!((role, peer), ("a", "b") | ("b", "a"))
            && owned_address(peer).is_ok_and(|expected| address == expected)
    }
}

/// Public ephemeral lab identities arrive over the driver's pipes, never a credential file.
struct OwnedPeer {
    name: String,
    id: mesh_core::NodeId,
    address: SocketAddrV4,
    initiate: bool,
    neighbor_started: bool,
    session_started: bool,
    path: Option<mesh_core::PathId>,
}

fn owned_packet(role: &str, sequence: u64) -> Vec<u8> {
    let payload = format!("owned-wan:{role}:{sequence}");
    let mut packet = vec![0u8; 20];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 253;
    packet[12..16].copy_from_slice(&[10, 99, 0, 1]);
    packet[16..20].copy_from_slice(&[10, 99, 0, 2]);
    let sum: u32 = packet
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u32::from(u16::from_be_bytes([b[0], b[1]])))
        .sum();
    let sum = (sum & 0xffff) + (sum >> 16);
    packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    packet.extend(payload.as_bytes());
    packet
}

fn preferred_bind(role: &str, configuration: &Value) -> Result<SocketAddrV4, Box<dyn Error>> {
    let mut actual = owned_address(role)?;
    if role == "a" {
        let port = configuration["local_port"]
            .as_u64()
            .filter(|port| (1024..=65535).contains(port))
            .ok_or("EXPECTED_ACTUAL_PREFERRED_LOCAL_PORT")?;
        actual.set_port(port as u16);
    } else if configuration.get("local_port").is_some() {
        return Err("PREFERRED_LOCAL_PORT_ONLY_FOR_A".into());
    }
    Ok(actual)
}

async fn owned_node(
    role: &str,
    preferred: bool,
    diagnostic: bool,
) -> Result<Value, Box<dyn Error>> {
    let process_started = Instant::now();
    let diagnostic_started = diagnostic.then(Instant::now);
    let mut actual = owned_address(role)?;
    owned_namespace()?;
    let identity = Identity::generate()?;
    let mut announcement = json!({"stage": "identity", "role": role, "public": identity.public(),
        "id": identity.id(), "local": actual.to_string()});
    if diagnostic {
        let stat = std::fs::read_to_string("/proc/self/stat")?;
        let start_time = stat
            .rsplit_once(')')
            .and_then(|(_, fields)| fields.split_whitespace().nth(19))
            .ok_or("OWNED_PROCESS_START_MISSING")?;
        let mut namespaces = serde_json::Map::new();
        for kind in ["user", "mnt", "net"] {
            namespaces.insert(
                kind.to_string(),
                json!(std::fs::read_link(format!("/proc/self/ns/{kind}"))?.to_string_lossy()),
            );
        }
        announcement["process"] = json!({"pid": std::process::id(), "start_time": start_time,
            "namespaces": namespaces, "uid_map": std::fs::read_to_string("/proc/self/uid_map")?});
    }
    emit(&announcement);
    let (sender, commands) = std::sync::mpsc::sync_channel(16);
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    // The witness waits for both clients' actual mapping tuples before its public peer setup.
    let configuration_bound = if preferred {
        PREFERRED_BOUND.saturating_sub(process_started.elapsed())
    } else if diagnostic {
        OWNED_BOUND - Duration::from_secs(5)
    } else {
        MAPPING_BOUND * 3
    };
    let configuration: Value = serde_json::from_str(&commands.recv_timeout(configuration_bound)??)?;
    if preferred {
        actual = preferred_bind(role, &configuration)?;
    } else if configuration.get("local_port").is_some() {
        return Err("OWNED_LOCAL_PORT_IS_FIXED".into());
    }
    let entries = configuration["peers"]
        .as_array()
        .ok_or("EXPECTED_OWNED_PEERS")?;
    if entries.len() != 2 {
        return Err("EXPECTED_TWO_OWNED_PEERS".into());
    }
    let mut trust = Trust::new([0x6a; 32]);
    trust.add(identity.public(), false, true);
    let mut peers: Vec<OwnedPeer> = Vec::new();
    for entry in entries {
        let name = entry["name"].as_str().ok_or("EXPECTED_OWNED_PEER_NAME")?;
        let public: [u8; 32] = serde_json::from_value(entry["public"].clone())?;
        let address: SocketAddrV4 = entry["address"]
            .as_str()
            .ok_or("EXPECTED_OWNED_PEER_TUPLE")?
            .parse()?;
        let id = node_id(&public);
        if !owned_peer_address(role, name, address)
            || id == identity.id()
            || peers
                .iter()
                .any(|peer| peer.name == name || peer.id == id || peer.address == address)
        {
            return Err("BAD_OWNED_PEER".into());
        }
        trust.add(public, false, true);
        peers.push(OwnedPeer {
            name: name.to_string(),
            id,
            address,
            initiate: role == "witness" || role == "a" && name == "b",
            neighbor_started: false,
            session_started: false,
            path: None,
        });
    }
    let mut node = Node::bind_in_scope(
        identity,
        trust,
        &[actual.into()],
        NetScope::IsolatedLab,
        Limits::default(),
    )?;
    owned_socket(&node.addresses()?, actual)?;
    for peer in &peers {
        node.add_peer(peer.id, vec![peer.address.into()])?;
    }
    let result = drive_owned_node(
        &mut node,
        role,
        actual,
        &mut peers,
        &commands,
        preferred.then_some(process_started),
        diagnostic_started,
    )
    .await;
    // Even a failed stage cancels and deletes only this Node's mapping while the other polls.
    let shutdown = node.disable_port_mapping().await;
    let cleared = node.port_mapping_observation().is_none();
    // Cleanup still runs, but the stage's own error must not be masked by a shutdown error.
    let mut result = result?;
    shutdown?;
    result["observation_cleared"] = json!(cleared);
    Ok(result)
}

async fn drive_owned_node(
    node: &mut Node,
    role: &str,
    actual: SocketAddrV4,
    peers: &mut [OwnedPeer],
    commands: &std::sync::mpsc::Receiver<std::io::Result<String>>,
    preferred_started: Option<Instant>,
    diagnostic_started: Option<Instant>,
) -> Result<Value, Box<dyn Error>> {
    let preferred = preferred_started.is_some();
    let diagnostic = diagnostic_started.is_some();
    let mut mapped = role != "witness" && !(preferred && role == "a");
    if mapped {
        node.enable_port_mapping(
            binding(*actual.ip(), GATEWAY, "veth-a"),
            &tokio::runtime::Handle::current(),
        )?;
    }
    let bound = if let Some(since) = preferred_started {
        PREFERRED_BOUND.saturating_sub(since.elapsed())
    } else if diagnostic {
        OWNED_BOUND - Duration::from_secs(5)
    } else {
        OWNED_BOUND
    };
    let started = Instant::now();
    let mut mapping_started = started;
    let base_wall = wall()?;
    let mut published = false;
    let mut ready = false;
    let mut sent = 0u64;
    let mut received = 0u64;
    let mut mapping_samples = 0u64;
    loop {
        let elapsed = started.elapsed();
        let now = elapsed.as_millis() as u64;
        let wall = base_wall + elapsed.as_secs();
        let stage_elapsed = diagnostic_started.map_or(elapsed, |since| since.elapsed());
        if stage_elapsed >= bound {
            return Err("OWNED_NODE_STAGE_TIMEOUT".into());
        }
        node.poll(wall, now)?;
        if node.port_mapping_observation().is_some() {
            mapping_samples += 1;
        }
        if !published {
            if mapped && !diagnostic {
                if let Some(observation) = seen(node) {
                    let current = node
                        .port_mapping_observation()
                        .ok_or("OWNED_MAPPING_DISAPPEARED")?;
                    if current.socket != 0
                        || current.binding.local_addr != *actual.ip()
                        || current.binding.gateway_addr != GATEWAY
                        || current.binding.interface != "veth-a"
                        || observation.local != actual
                        || *observation.external.ip() != OWNED_WAN
                        || observation.external.port() < 1024
                    {
                        return Err("OWNED_MAPPING_TUPLE_MISMATCH".into());
                    }
                    emit(
                        &json!({"stage": "mapped", "role": role, "observation": observation.json(),
                        "local": actual.to_string(), "scope": "IsolatedLab", "mapping_socket": current.socket,
                        "binding": {"local": current.binding.local_addr.to_string(),
                            "gateway": current.binding.gateway_addr.to_string(), "interface": current.binding.interface},
                        "wire_same_nonzero_suggestion_proven": false}),
                    );
                    published = true;
                } else if mapping_started.elapsed() >= MAPPING_BOUND {
                    return Err("OWNED_NODE_MAPPING_TIMEOUT".into());
                }
            } else {
                emit(
                    &json!({"stage": "bound", "role": role, "local": actual.to_string(),
                    "scope": "IsolatedLab"}),
                );
                published = true;
            }
        }
        for peer in peers.iter_mut().filter(|peer| peer.initiate) {
            if !peer.neighbor_started {
                node.begin_neighbor_on(peer.id, 0, peer.address.into(), wall, now)?;
                peer.neighbor_started = true;
            }
            if node.neighbor_epoch(peer.id).is_some() && !peer.session_started {
                node.begin_session(peer.id, wall, now)?;
                peer.session_started = true;
            }
            if node.session_epoch(peer.id).is_some() && peer.path.is_none() {
                peer.path = Some(node.install(vec![node.id(), peer.id], 90, wall, now)?);
            }
        }
        if published
            && !ready
            && peers
                .iter()
                .filter(|p| p.initiate)
                .all(|p| p.path.is_some_and(|path| node.is_active(path, now)))
        {
            ready = true;
            emit(&json!({"stage": "ready", "role": role}));
        }
        while let Some(packet) = node.receive_ip() {
            let peer = peers
                .iter()
                .find(|peer| peer.id == packet.peer)
                .ok_or("OWNED_DATA_PEER_MISMATCH")?;
            if packet.socket != 0 || packet.ingress != peer.id {
                return Err("OWNED_DATA_INGRESS_MISMATCH".into());
            }
            received += 1;
            emit(
                &json!({"stage": "received", "role": role, "from": peer.name,
                "socket": packet.socket, "local": actual.to_string(), "peer": packet.peer,
                "ingress": packet.ingress, "epoch": packet.epoch, "packet": packet.packet,
                "received": received}),
            );
        }
        match commands.try_recv() {
            Ok(line) => {
                let command: Value = serde_json::from_str(&line?)?;
                match command["op"].as_str() {
                    Some("lan-peer") if preferred && role == "b" => {
                        let address: SocketAddrV4 = command["address"]
                            .as_str()
                            .ok_or("EXPECTED_PREFERRED_LAN_TUPLE")?
                            .parse()?;
                        let peer = peers
                            .iter_mut()
                            .find(|peer| peer.name == "a")
                            .ok_or("PREFERRED_LAN_PEER_MISSING")?;
                        if *address.ip() != LOCAL
                            || address.port() < 1024
                            || node.neighbor_epoch(peer.id).is_some()
                            || node.session_epoch(peer.id).is_some()
                        {
                            return Err("PREFERRED_LAN_SETUP_TOO_LATE_OR_BAD_TUPLE".into());
                        }
                        if address != peer.address {
                            node.add_peer(peer.id, vec![address.into()])?;
                            peer.address = address;
                        }
                        emit(
                            &json!({"stage": "lan-peer", "local": actual.to_string(), "remote": address.to_string()}),
                        );
                    }
                    Some("map") if preferred && role == "a" && !mapped && ready => {
                        node.enable_port_mapping(
                            binding(*actual.ip(), GATEWAY, "veth-a"),
                            &tokio::runtime::Handle::current(),
                        )?;
                        mapped = true;
                        published = false;
                        mapping_started = Instant::now();
                    }
                    Some("observation") if preferred && mapped => {
                        emit(&json!({"stage": "observation", "role": role,
                            "local": actual.to_string(), "observation": seen(node).as_ref().map(Seen::json)}));
                    }
                    Some("observe") if diagnostic => {
                        let mut answer = owned_observation(node, role, actual);
                        answer["mapping_samples"] = json!(mapping_samples);
                        answer["elapsed_ms"] = json!(now);
                        emit(&answer);
                    }
                    Some("stop") => {
                        return Ok(json!({"stage": "stopped", "role": role,
                        "status": "PASS_OWNED_NODE_STOPPED", "sent": sent, "received": received,
                        "reachability": "unknown", "public_deployment_allowed": false}));
                    }
                    Some("send") if ready => {
                        let peer = peers
                            .iter()
                            .find(|peer| command["peer"].as_str() == Some(peer.name.as_str()))
                            .ok_or("OWNED_SEND_PEER_MISSING")?;
                        let sequence = command["sequence"]
                            .as_u64()
                            .filter(|seq| *seq > 0)
                            .ok_or("OWNED_SEND_SEQUENCE_MISSING")?;
                        let path = peer.path.ok_or("OWNED_SEND_PATH_MISSING")?;
                        let transport = node.path_transport(path, false, now)?;
                        if transport.socket != 0
                            || transport.local_addr != SocketAddr::V4(actual)
                            || transport.remote_addr != SocketAddr::V4(peer.address)
                        {
                            return Err("OWNED_SEND_TRANSPORT_MISMATCH".into());
                        }
                        let packet = owned_packet(role, sequence);
                        node.send_ip(path, &packet, 8, Some(false), now)?;
                        sent += 1;
                        emit(&json!({"stage": "sent", "role": role, "to": peer.name,
                            "sequence": sequence, "sent": sent, "packet": packet,
                            "path": path, "epoch": transport.epoch, "hop_epoch": transport.hop_epoch,
                            "socket": transport.socket, "local": transport.local_addr.to_string(),
                            "remote": transport.remote_addr.to_string()}));
                    }
                    _ => return Err("BAD_OWNED_NODE_COMMAND".into()),
                }
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                return Err("OWNED_DRIVER_CLOSED".into());
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
        }
        tokio::time::sleep(POLL).await;
    }
}

/// A read-only diagnostic, not a backend error API or a protocol-selection override.
fn owned_observation(node: &Node, role: &str, actual: SocketAddrV4) -> Value {
    let observation = node.port_mapping_observation();
    json!({"stage": "observation", "role": role, "local": actual.to_string(),
        "scope": "IsolatedLab", "mapping_obtained": observation.is_some(),
        "mapping_socket": observation.as_ref().map(|value| value.socket),
        "binding": observation.as_ref().map(|value| json!({"local": value.binding.local_addr.to_string(),
            "gateway": value.binding.gateway_addr.to_string(), "interface": value.binding.interface})),
        "observation": seen(node).map(|value| value.json()),
        "backend_error": null, "backend_error_status": "UNKNOWN",
        "diagnostic_gap": "Node exposes no per-attempt backend refusal code"})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_tuples_are_exact_and_never_select_a_sibling_socket() {
        let a = owned_address("a").unwrap();
        let b = owned_address("b").unwrap();
        assert_eq!(a.port(), b.port());
        assert_ne!(a.ip(), b.ip());
        assert!(owned_socket(&[a.into()], a).is_ok());
        assert!(owned_socket(&[b.into()], a).is_err());
        assert!(owned_socket(&[a.into(), b.into()], a).is_err());
        assert!(owned_address("other").is_err());
        assert!(owned_peer_address("a", "b", b));
        assert!(!owned_peer_address("a", "b", a));
        let external = SocketAddrV4::new(OWNED_WAN, 40000);
        assert!(owned_peer_address("witness", "a", external));
        for wrong in [
            a,
            b,
            SocketAddrV4::new(OWNED_WAN, 0),
            SocketAddrV4::new(Ipv4Addr::new(198, 18, 44, 1), 40000),
        ] {
            assert!(!owned_peer_address("witness", "a", wrong));
        }
        for role in ["a", "b", "witness"] {
            assert!(
                NetScope::IsolatedLab
                    .permits_address(IpAddr::V4(*owned_address(role).unwrap().ip()))
            );
        }
        let first = owned_packet("witness", 1);
        mesh_core::session::validate_ip(&first).unwrap();
        assert_eq!(&first[20..], b"owned-wan:witness:1");
        assert_ne!(first, owned_packet("witness", 2));
    }

    #[test]
    fn preferred_ports_only_change_as_actual_local_bind_for_a() {
        assert_eq!(
            preferred_bind("a", &json!({"local_port": 40001})).unwrap(),
            SocketAddrV4::new(LOCAL, 40001)
        );
        assert_eq!(
            preferred_bind("b", &json!({})).unwrap(),
            owned_address("b").unwrap()
        );
        assert_eq!(PREFERRED_BOUND, Duration::from_secs(270));
        for bad in [
            json!(0),
            json!(1023),
            json!(65536),
            json!(true),
            json!("40001"),
            json!(null),
        ] {
            assert!(preferred_bind("a", &json!({"local_port": bad})).is_err());
        }
        for role in ["b", "witness", "other"] {
            assert!(preferred_bind(role, &json!({"local_port": 40001})).is_err());
        }
    }

    #[test]
    fn diagnostic_absence_is_unknown_not_a_fabricated_refusal() {
        let node = node(Ipv4Addr::LOCALHOST).unwrap();
        let SocketAddr::V4(actual) = node.addresses().unwrap()[0] else {
            panic!("EXPECTED_IPV4_SOCKET");
        };
        let answer = owned_observation(&node, "a", actual);
        assert_eq!(answer["stage"], "observation");
        assert_eq!(answer["mapping_obtained"], false);
        assert_eq!(answer["backend_error_status"], "UNKNOWN");
        for field in ["observation", "binding", "mapping_socket", "backend_error"] {
            assert!(answer[field].is_null());
        }
    }

    #[test]
    fn only_confirmed_bounded_grants_drive_real_waits() {
        for seconds in [1, 120, MAX_LEASE_SECONDS] {
            assert_eq!(
                confirmed_lease(Some(seconds)),
                Some(Duration::from_secs(seconds))
            );
        }
        for lease in [None, Some(0), Some(MAX_LEASE_SECONDS + 1), Some(7200)] {
            assert_eq!(confirmed_lease(lease), None);
        }
    }
}
