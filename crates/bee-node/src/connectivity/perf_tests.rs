//! Throughput fixture for an owned lab, not a production benchmark or a public-network gate.
//! The connectivity matrix runs as ignored tests and reuses this module's namespace ownership check.
#[cfg(feature = "connectivity-dht")]
#[path = "network_tests.rs"]
mod network;
use super::*;
use crate::Limits;
use crate::connectivity::mapping::Reachability;
use bee_core::membership::{Ticket, TicketClaims};
use portmapper::GatewayBinding;
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::Write,
    net::UdpSocket,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    time::Instant,
};

const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
const PACKETS: usize = 256;
const PAYLOAD: usize = 512;

fn require(ok: bool, code: &'static str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Error::Invalid(code))
    }
}

/// Verify kernel facts too: an environment string alone never authorizes network IO.
fn guard() -> Result<PathBuf> {
    require(
        std::env::var("BEE_PERF_ALLOW").as_deref() == Ok("owned"),
        "PERF_OPT_IN",
    )?;
    let inode =
        |name: &str| -> Result<u64> { Ok(fs::metadata(format!("/proc/self/ns/{name}"))?.ino()) };
    for (name, key) in [("net", "BEE_PERF_NETNS"), ("user", "BEE_PERF_USERNS")] {
        let expected = std::env::var(key).ok().and_then(|s| s.parse::<u64>().ok());
        require(expected == Some(inode(name)?), "PERF_NAMESPACE_MISMATCH")?;
    }
    let rows: Vec<Vec<u64>> = fs::read_to_string("/proc/self/uid_map")?
        .lines()
        .map(|line| {
            line.split_whitespace()
                .filter_map(|s| s.parse().ok())
                .collect()
        })
        .collect();
    require(
        rows.len() == 1 && rows[0].len() == 3 && rows[0][0] == 0 && rows[0][2] == 1,
        "PERF_USER_NAMESPACE",
    )?;
    let net = File::open("/proc/self/ns/net")?;
    // SAFETY: NS_GET_USERNS takes a live netns FD, no pointer, and returns a new owned FD.
    let owner = unsafe { libc::ioctl(net.as_raw_fd(), 0xb701 as libc::c_ulong) };
    require(owner >= 0, "PERF_NETNS_OWNER")?;
    // SAFETY: the successful ioctl returned a fresh descriptor owned exactly once here.
    let owner = File::from(unsafe { OwnedFd::from_raw_fd(owner) });
    require(
        owner.metadata()?.ino() == inode("user")?,
        "PERF_NETNS_OWNER",
    )?;
    fixture_default_route(&fs::read_to_string("/proc/net/route")?)?;
    require(
        !fs::read_to_string("/proc/net/ipv6_route")?
            .lines()
            .any(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                fields.first() == Some(&"00000000000000000000000000000000")
                    && fields.get(1) == Some(&"00")
                    && fields
                        .get(8)
                        .and_then(|flags| u32::from_str_radix(flags, 16).ok())
                        .is_some_and(|flags| flags & 1 != 0)
            }),
        "PERF_DEFAULT_ROUTE",
    )?;
    let path =
        PathBuf::from(std::env::var("BEE_PERF_INPUT").map_err(|_| Error::Invalid("PERF_INPUT"))?);
    let meta = fs::symlink_metadata(&path)?;
    // SAFETY: geteuid has no arguments and performs no IO.
    require(
        meta.is_dir() && meta.mode() & 0o7777 == 0o700 && meta.uid() == unsafe { libc::geteuid() },
        "PERF_INPUT_PERMISSIONS",
    )?;
    Ok(path)
}

fn fixture_default_route(routes: &str) -> Result<()> {
    let defaults: Vec<Vec<_>> = routes
        .lines()
        .skip(1)
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .filter(|fields| fields.get(1) == Some(&"00000000") && fields.get(7) == Some(&"00000000"))
        .collect();
    require(defaults.len() == 1, "PERF_DEFAULT_ROUTE")?;
    let route = &defaults[0];
    let gateway = u32::from_str_radix(route[2], 16).ok();
    let flags = u32::from_str_radix(route[3], 16).ok();
    require(
        route[0] == "veth-a"
            && gateway == Some(u32::from_ne_bytes(GATEWAY.octets()))
            && flags == Some(3),
        "PERF_DEFAULT_ROUTE",
    )
}

#[test]
fn only_the_owned_client_default_gateway_is_accepted() -> Result<()> {
    let row = format!(
        "veth-a 00000000 {:08X} 0003 0 0 0 00000000 0 0 0\n",
        u32::from_ne_bytes(GATEWAY.octets())
    );
    let routes = format!("Iface Destination Gateway Flags RefCnt Use Metric Mask\n{row}");
    fixture_default_route(&routes)?;
    assert!(fixture_default_route("Iface Destination Gateway Flags\n").is_err());
    assert!(fixture_default_route(&format!("{routes}{row}")).is_err());
    assert!(fixture_default_route(&routes.replace("veth-a", "eth0")).is_err());
    assert!(fixture_default_route(&routes.replace("0003", "0001")).is_err());
    let wrong = format!("{:08X}", u32::from_ne_bytes(GATEWAY.octets()));
    assert!(fixture_default_route(&routes.replace(&wrong, "01010101")).is_err());
    Ok(())
}

#[derive(Default)]
struct DataProgress {
    attempted: usize,
    sent: usize,
    received: usize,
    send_failure: usize,
    receive_checks: usize,
}

impl DataProgress {
    fn attempt(&mut self, sent: bool) {
        self.attempted += 1;
        self.sent += usize::from(sent);
        self.send_failure += usize::from(!sent);
    }

    fn observe(&mut self, received: bool) {
        self.receive_checks += 1;
        self.received += usize::from(received);
    }

    fn json(&self, abort_error: Option<&str>) -> Value {
        json!({"planned":PACKETS, "attempted":self.attempted, "sent":self.sent,
            "received":self.received, "send_failure":self.send_failure,
            "receive_checks":self.receive_checks, "unattempted":PACKETS - self.attempted,
            "abort_error":abort_error, "status":if abort_error.is_some() { "ABORTED" }
                else if self.attempted == PACKETS { "COMPLETE" } else { "NOT_STARTED" }})
    }
}

#[test]
fn aborted_data_keeps_progress_before_and_after_sampling_failures() {
    fn midway(progress: &mut DataProgress) -> Result<()> {
        progress.attempt(true);
        progress.observe(true);
        progress.attempt(false);
        progress.observe(false);
        Err(Error::Invalid("MID_DATA_FAILED"))
    }
    let mut progress = DataProgress::default();
    let before = progress.json(Some("SAMPLE_BEFORE_FAILED"));
    assert_eq!(before["attempted"], 0);
    assert_eq!(before["unattempted"], PACKETS);
    assert!(midway(&mut progress).is_err());
    let partial = progress.json(Some("MID_DATA_FAILED"));
    assert_eq!(partial["planned"], PACKETS);
    assert_eq!(partial["attempted"], 2);
    assert_eq!(partial["sent"], 1);
    assert_eq!(partial["received"], 1);
    assert_eq!(partial["send_failure"], 1);
    assert_eq!(partial["unattempted"], PACKETS - 2);
    for _ in 2..PACKETS {
        progress.attempt(true);
        progress.observe(true);
    }
    let after = progress.json(Some("SAMPLE_AFTER_FAILED"));
    assert_eq!(after["attempted"], PACKETS);
    assert_eq!(after["received"], PACKETS - 1);
    assert_eq!(after["send_failure"], 1);
    assert_eq!(after["unattempted"], 0);
    assert_eq!(after["status"], "ABORTED");
}

fn emit(value: Value) {
    println!("PERF_JSON {}", value);
}

fn read_identity(input: &Path, name: &str) -> Result<Identity> {
    Identity::read_private(&mut File::open(input.join(name))?)
}

// The LAN bind is intentional: the existing protected member helper binds only loopback.
fn lan_member(
    input: &Path,
    scratch: &Scratch,
    root: &Identity,
    name: &str,
    port: u16,
) -> Result<(Node, Ticket)> {
    let identity = read_identity(input, name)?;
    let ticket = Ticket::sign(
        TicketClaims {
            network: network_id(&root.public()),
            subject: identity.public(),
            revision: 1,
            not_before: WALL,
            expires: WALL + 60,
            relay: true,
            data: true,
            revoked: false,
        },
        root,
    )?;
    let node = Node::bind_member(
        identity,
        crate::enrollment::Config {
            ticket: ticket.clone(),
            authorities: vec![root.public()],
            sequence_file: scratch.0.join(name),
            management: crate::management::Config {
                state_file: scratch.0.join(format!("{name}.management")),
                governance_public: root.public(),
                epoch: 1,
                realm: [1; 16],
                initialize: true,
            },
        },
        &[SocketAddr::from((CLIENT, port))],
        Limits::default(),
        WALL,
        0,
    )?;
    Ok((node, ticket))
}

fn stat_ticks(stat: &str) -> Result<(u64, u64)> {
    let tail = stat
        .rsplit_once(") ")
        .ok_or(Error::Invalid("PERF_PROC_STAT"))?
        .1;
    let fields: Vec<_> = tail.split_whitespace().collect();
    require(fields.len() > 12, "PERF_PROC_FIELDS")?;
    let tick = |index: usize| {
        fields[index]
            .parse::<u64>()
            .map_err(|_| Error::Invalid("PERF_PROC_NUMBER"))
    };
    Ok((tick(11)?, tick(12)?))
}

#[test]
fn proc_ticks_handle_spaces_and_parentheses_without_assuming_hertz() -> Result<()> {
    let sample = format!(
        "1 (odd ) name) S {}",
        (1..=12)
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(" ")
    );
    assert_eq!(stat_ticks(&sample)?, (11, 12));
    assert!(stat_ticks("missing delimiter").is_err());
    assert!(stat_ticks("1 (short) S 0").is_err());
    Ok(())
}

fn proc_sample() -> Result<Value> {
    let (user_ticks, system_ticks) = stat_ticks(&fs::read_to_string("/proc/self/stat")?)?;
    let number = |text: &str| {
        text.parse::<u64>()
            .map_err(|_| Error::Invalid("PERF_PROC_NUMBER"))
    };
    let status = fs::read_to_string("/proc/self/status")?;
    let memory = |key: &str| -> Result<u64> {
        let line = status
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .ok_or(Error::Invalid("PERF_PROC_STATUS"))?;
        let parts: Vec<_> = line.split_whitespace().collect();
        require(parts.len() == 2 && parts[1] == "kB", "PERF_PROC_UNIT")?;
        number(parts[0])?
            .checked_mul(1024)
            .ok_or(Error::Invalid("PERF_PROC_OVERFLOW"))
    };
    let snmp = fs::read_to_string("/proc/net/snmp")?;
    let mut udp = serde_json::Map::new();
    let mut lines = snmp.lines();
    while let Some(header) = lines.next() {
        if header.starts_with("Udp: ") {
            let values = lines.next().ok_or(Error::Invalid("PERF_PROC_SNMP"))?;
            let names: Vec<_> = header.split_whitespace().skip(1).collect();
            let values: Vec<_> = values.split_whitespace().skip(1).collect();
            require(names.len() == values.len(), "PERF_PROC_SNMP")?;
            for (name, value) in names.iter().zip(values) {
                udp.insert((*name).to_string(), json!(number(value)?));
            }
            break;
        }
    }
    require(!udp.is_empty(), "PERF_PROC_FIELDS")?;
    Ok(json!({"user_ticks":user_ticks, "system_ticks":system_ticks,
        "rss_bytes":memory("VmRSS:")?, "hwm_bytes":memory("VmHWM:")?, "udp":udp}))
}

fn now(start: Instant) -> u64 {
    start.elapsed().as_millis() as u64
}

fn drive(nodes: &mut [Node], runtime: &tokio::runtime::Runtime, start: Instant) -> Result<()> {
    runtime.block_on(async { tokio::task::yield_now().await });
    pump(nodes, now(start))
}

#[test]
#[ignore = "requires connectivity-dht, connectivity-mapping, isolated-kernel-fixture and owned runner"]
fn owned_holder() -> Result<()> {
    let input = guard()?;
    for name in ["root", "a", "b"] {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(input.join(name))?;
        Identity::generate()?.write_private(&mut file)?;
    }
    let root = read_identity(&input, "root")?;
    let secret_path = input.join("discovery");
    let key = {
        let secret = DiscoverySecret::create(&secret_path, network_id(&root.public()))?;
        *secret.current()?.as_bytes()
    };
    let (_testnet, bootstrap) = testnet();
    require(
        bootstrap
            .iter()
            .all(|a| a.ip().is_loopback() && a.port() != 0),
        "PERF_DHT_NOT_LOOPBACK",
    )?;
    // Component work belongs to this holder, never to OFF's CPU/RSS/HWM sample.
    let searcher = backend(&bootstrap)?;
    settle();
    let started = Instant::now();
    let candidates = searcher.lookup(key)?;
    let lookup_ns = started.elapsed().as_nanos() as u64;
    searcher.close()?;
    let ready = json!({"kind":"holder", "bootstrap":bootstrap.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "component_lookup_ns":lookup_ns, "component_candidates":candidates.len(),
        "component_new_sessions":null, "conversion_status":"NOT_MEASURED"});
    let encoded = serde_json::to_vec(&ready).map_err(|_| Error::Invalid("PERF_JSON"))?;
    let temporary = input.join("ready.tmp");
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(&encoded)?;
    }
    // Publish atomically without replacing an existing file or sidecar symlink.
    fs::hard_link(&temporary, input.join("ready.json"))?;
    fs::remove_file(temporary)?;
    emit(ready);
    let until = Instant::now() + Duration::from_secs(90);
    while Instant::now() < until && !input.join("stop").exists() {
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

fn check_lookup_deadline(observed_at: Instant, deadline: Instant) -> Result<()> {
    require(observed_at < deadline, "PERF_WORKER_LOOKUP_NOT_OBSERVED")
}

#[test]
fn lookup_observation_respects_the_absolute_deadline() {
    let before = Instant::now();
    let deadline = before + Duration::from_nanos(1);
    assert!(check_lookup_deadline(before, deadline).is_ok());
    assert!(check_lookup_deadline(deadline, deadline).is_err());
    assert!(check_lookup_deadline(deadline + Duration::from_nanos(1), deadline).is_err());
}

fn silent_worker_requests(socket: Option<&UdpSocket>, node: &Node) -> Result<usize> {
    let (Some(socket), Some(source)) = (socket, node.discovery_local_addr()) else {
        return Ok(0);
    };
    let mut received = 0;
    let mut bytes = [0; 4096];
    for _ in 0..32 {
        match socket.recv_from(&mut bytes) {
            Ok((size, actual)) => {
                require(
                    size > 0 && actual == SocketAddr::V4(source),
                    "PERF_SILENT_SOURCE",
                )?;
                received += 1;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(received)
}

#[test]
#[ignore = "requires connectivity-dht, connectivity-mapping, isolated-kernel-fixture and owned runner"]
fn owned_mode() -> Result<()> {
    run_mode(false)
}

#[test]
#[ignore = "requires the owned runner and a live receive-without-reply DHT fixture"]
fn owned_unresponsive_mode() -> Result<()> {
    run_mode(true)
}

fn run_mode(unresponsive: bool) -> Result<()> {
    let input = guard()?;
    let mode = std::env::var("BEE_PERF_MODE").map_err(|_| Error::Invalid("PERF_MODE"))?;
    require(matches!(mode.as_str(), "OFF" | "ON"), "PERF_MODE")?;
    require(!unresponsive || mode == "ON", "PERF_SILENT_MODE")?;
    let silent = if unresponsive {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        socket.set_nonblocking(true)?;
        Some(socket)
    } else {
        None
    };
    let mut silent_requests = 0;
    let mut silent_first_request_ns = None;
    let mut data_received_ns = Vec::new();
    let mut post_lookup_data_received_ns = None;
    let ready: Value = serde_json::from_slice(&fs::read(input.join("ready.json"))?)
        .map_err(|_| Error::Invalid("PERF_JSON"))?;
    let mut bootstrap: Vec<SocketAddrV4> = ready["bootstrap"]
        .as_array()
        .ok_or(Error::Invalid("PERF_BOOTSTRAP"))?
        .iter()
        .map(|value| {
            value
                .as_str()
                .ok_or(Error::Invalid("PERF_BOOTSTRAP"))?
                .parse()
                .map_err(|_| Error::Invalid("PERF_BOOTSTRAP"))
        })
        .collect::<Result<_>>()?;
    require(
        !bootstrap.is_empty()
            && bootstrap
                .iter()
                .all(|a| a.ip().is_loopback() && a.port() != 0),
        "PERF_DHT_NOT_LOOPBACK",
    )?;
    if let Some(socket) = &silent {
        let SocketAddr::V4(address) = socket.local_addr()? else {
            return Err(Error::Invalid("PERF_SILENT_ADDRESS"));
        };
        bootstrap = vec![address];
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let scratch = Scratch::new()?;
    let root = read_identity(&input, "root")?;
    let (a, _) = lan_member(&input, &scratch, &root, "a", 47881)?;
    let (b, ticket) = lan_member(&input, &scratch, &root, "b", 47882)?;
    let mut nodes = vec![a, b];
    let addresses = nodes[1].addresses()?;
    let b_id = nodes[0].add_bootstrap(ticket, addresses, WALL, 0)?;
    let start = Instant::now();
    let mut before = None;
    let mut progress = DataProgress::default();
    let mut data_start = None;
    let mut idle_start = None;
    let mut measurements = json!({
        "background_enable_ns":null, "connection_ns":null, "connection_total_ns":null,
        "connection_after":null, "mapping_wait_ns":null, "mapping_observation":null,
        "mapping_requested":0, "mapping_successes":null, "mapping_failures":null,
        "mapping_failure_kind":null, "data_wall_ns":null, "data_before":null,
        "data_after":null, "packet_bytes":null, "payload_bytes":PAYLOAD,
        "idle_wall_ns":null, "idle_before":null, "idle_after":null,
    });
    let measured = (|| -> Result<()> {
        before = Some(proc_sample()?);
        let setup = Instant::now();
        if mode == "ON" {
            measurements["mapping_requested"] = json!(1);
            let enabled = nodes[0].enable_port_mapping(
                GatewayBinding {
                    local_addr: CLIENT,
                    gateway_addr: GATEWAY,
                    interface: "veth-a".to_string(),
                },
                runtime.handle(),
            );
            if let Err(error) = enabled {
                measurements["mapping_successes"] = json!(0);
                measurements["mapping_failures"] = json!(1);
                measurements["mapping_failure_kind"] = json!("ENABLE_FAILED");
                return Err(error);
            }
            if !unresponsive {
                let mut options = protected_seeds::config(&scratch, bootstrap.clone());
                options.secret = input.join("discovery");
                options.seeds = vec![b_id];
                nodes[0].enable_discovery(options, runtime.handle())?;
            }
        } else {
            require(
                nodes[0].port_mapping.is_none() && !nodes[0].discovery_enabled(),
                "PERF_OFF_BACKGROUND",
            )?;
        }
        measurements["background_enable_ns"] = json!(setup.elapsed().as_nanos() as u64);
        let connected = Instant::now();
        nodes[0].begin_neighbor(b_id, WALL, now(start))?;
        drive(&mut nodes, &runtime, start)?;
        session(&mut nodes, 0, 1, now(start))?;
        let route = path(&mut nodes, &[0, 1], now(start))?;
        let session_epoch = nodes[0].session_epoch(b_id);
        let hop_epoch = nodes[0].neighbor_epoch(b_id);
        measurements["connection_ns"] = json!(connected.elapsed().as_nanos() as u64);
        measurements["connection_total_ns"] = json!(setup.elapsed().as_nanos() as u64);
        measurements["connection_after"] = proc_sample()?;
        let mapping = Instant::now();
        if mode == "ON" {
            while mapping.elapsed() < Duration::from_secs(12)
                && nodes[0].port_mapping_observation().is_none()
            {
                runtime.block_on(async { tokio::time::sleep(Duration::from_millis(10)).await });
                drive(&mut nodes, &runtime, start)?;
            }
        }
        let mapping_ns = (mode == "ON").then(|| setup.elapsed().as_nanos() as u64);
        let mapping_ok = nodes[0].port_mapping_observation().is_some();
        if let Some(observed) = nodes[0].port_mapping_observation() {
            require(
                observed.local == mesh_addr(&nodes[0])? && observed.binding.gateway_addr == GATEWAY,
                "PERF_MAPPING_WRONG_SOCKET",
            )?;
            // A mapped tuple is never a reachability proof, so the real field is asserted and
            // emitted below instead of a literal that would pass without reading the observation.
            require(
                observed.reachable == Reachability::Unknown,
                "PERF_MAPPING_UNEXPECTED_REACHABILITY",
            )?;
        }
        let mapping_observation = nodes[0].port_mapping_observation().map(|observed| json!({
            "local":observed.local.to_string(), "external":observed.external.to_string(),
            "gateway":observed.binding.gateway_addr.to_string(), "observed_ms":observed.observed_ms,
            "lease_ms":observed.lease.map(|lease| lease.as_millis() as u64),
            // Upper-cased so the evidence token stays stable for existing readers; the value is
            // the observation's own field and a new variant would surface here as a build change.
            "reachability":format!("{:?}", observed.reachable).to_uppercase(),
        }));
        measurements["mapping_wait_ns"] = json!(mapping_ns);
        measurements["mapping_successes"] = json!(usize::from(mapping_ok));
        measurements["mapping_failures"] = json!(usize::from(mode == "ON" && !mapping_ok));
        measurements["mapping_failure_kind"] = json!(if mode == "ON" && !mapping_ok {
            Some("NO_OBSERVATION_BEFORE_DEADLINE")
        } else {
            None
        });
        measurements["mapping_observation"] = json!(mapping_observation);
        let packet = ipv4(&[0x5a; PAYLOAD]);
        measurements["packet_bytes"] = json!(packet.len());
        // Warm both modes identically without accumulating an inbox or exceeding DATA buckets.
        for _ in 0..8 {
            nodes[0].send_ip(route, &packet, 8, None, now(start))?;
            drive(&mut nodes, &runtime, start)?;
            require(
                nodes[1].receive_ip().is_some_and(|p| p.packet == packet),
                "PERF_WARM_DATA",
            )?;
        }
        if unresponsive {
            // The healthy path and its warm-up DATA precede the live, non-answering service.
            let mut options = protected_seeds::config(&scratch, bootstrap.clone());
            options.secret = input.join("discovery");
            options.seeds = vec![b_id];
            nodes[0].enable_discovery(options, runtime.handle())?;
        }
        measurements["data_before"] = proc_sample()?;
        let started = Instant::now();
        data_start = Some(started);
        for _ in 0..PACKETS {
            progress.attempt(
                nodes[0]
                    .send_ip(route, &packet, 8, None, now(start))
                    .is_ok(),
            );
            let driven = drive(&mut nodes, &runtime, start);
            silent_requests += silent_worker_requests(silent.as_ref(), &nodes[0])?;
            if silent_requests > 0 && silent_first_request_ns.is_none() {
                silent_first_request_ns =
                    Some(crate::connectivity::discovery::lookup_trace_clock_ns());
            }
            let received = nodes[1].receive_ip().is_some_and(|p| p.packet == packet);
            if unresponsive && received && silent_first_request_ns.is_some() {
                data_received_ns.push(crate::connectivity::discovery::lookup_trace_clock_ns());
            }
            progress.observe(received);
            driven?;
        }
        measurements["data_wall_ns"] = json!(started.elapsed().as_nanos() as u64);
        measurements["data_after"] = proc_sample()?;
        measurements["idle_before"] = proc_sample()?;
        let idle = Instant::now();
        idle_start = Some(idle);
        while idle.elapsed() < Duration::from_secs(1) {
            runtime.block_on(async { tokio::time::sleep(Duration::from_millis(10)).await });
            drive(&mut nodes, &runtime, start)?;
        }
        measurements["idle_wall_ns"] = json!(idle.elapsed().as_nanos() as u64);
        measurements["idle_after"] = proc_sample()?;
        if mode == "ON" {
            // Observe the first natural query within the unchanged 25-second case budget.
            let deadline = start + Duration::from_secs(15);
            let snapshot = loop {
                silent_requests += silent_worker_requests(silent.as_ref(), &nodes[0])?;
                let observed = nodes[0]
                    .discovery
                    .as_ref()
                    .and_then(|worker| worker.test_snapshot());
                check_lookup_deadline(Instant::now(), deadline)?;
                if let Some((generation, snapshot)) = observed
                    && generation == snapshot.generation
                {
                    break snapshot;
                }
                runtime.block_on(async { tokio::time::sleep(Duration::from_millis(10)).await });
                drive(&mut nodes, &runtime, start)?;
            };
            measurements["lookup_completion_observed_ns"] =
                json!(start.elapsed().as_nanos() as u64);
            measurements["worker_lookup_batch"] = json!({
                "generation":snapshot.generation, "sequence":snapshot.sequence,
                "hints":snapshot.hints.len(), "error":snapshot.error,
            });
            if unresponsive {
                require(
                    silent_requests > 0
                        && !data_received_ns.is_empty()
                        && snapshot.hints.is_empty()
                        && snapshot.error == Some("DISCOVERY_LOOKUP_EMPTY"),
                    "PERF_SILENT_QUERY_NOT_PROVEN",
                )?;
                nodes[0].send_ip(route, &packet, 8, None, now(start))?;
                drive(&mut nodes, &runtime, start)?;
                require(
                    nodes[1].receive_ip().is_some_and(|p| p.packet == packet)
                        && nodes[0].session_epoch(b_id) == session_epoch
                        && nodes[0].neighbor_epoch(b_id) == hop_epoch
                        && nodes[0].is_active(route, now(start)),
                    "PERF_SILENT_BUSINESS_PATH_CHANGED",
                )?;
                post_lookup_data_received_ns =
                    Some(crate::connectivity::discovery::lookup_trace_clock_ns());
            }
        }
        Ok(())
    })();
    for (key, started) in [("data_wall_ns", data_start), ("idle_wall_ns", idle_start)] {
        if measurements[key].is_null() {
            measurements[key] = json!(started.map(|at| at.elapsed().as_nanos() as u64));
        }
    }
    let total_wall_ns = start.elapsed().as_nanos() as u64;
    let after = proc_sample();
    let abort_error = measured
        .as_ref()
        .err()
        .or(after.as_ref().err())
        .map(ToString::to_string);
    // Always attempt both shutdowns, even if setup, a handshake, DATA or sampling failed.
    let discovery_cleanup = runtime.block_on(nodes[0].disable_discovery());
    let mapping_cleanup = runtime.block_on(nodes[0].disable_port_mapping());
    let cleaned = discovery_cleanup.is_ok() && mapping_cleanup.is_ok();
    emit(json!({"kind":"mode", "mode":mode, "pid":std::process::id(),
        "features":["connectivity-dht","connectivity-mapping","isolated-kernel-fixture"],
        "discovery_mode":if mode == "ON" { "LOOKUP_ONLY_ANNOUNCE_FALSE" } else { "OFF" },
        "bootstrap":bootstrap.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "before":before, "after":after.as_ref().ok(), "total_wall_ns":total_wall_ns,
        "unresponsive_discovery":unresponsive, "silent_worker_requests":silent_requests,
        "silent_fixture_replies":0, "data_packets_during_lookup":null,
        "silent_first_request_ns":silent_first_request_ns,
        "data_after_request_received_ns":data_received_ns,
        "post_lookup_data_received_ns":post_lookup_data_received_ns,
        "post_lookup_data_delivered":unresponsive && measured.is_ok(),
        "measurements":measurements, "data_progress":progress.json(abort_error.as_deref()),
        "error":abort_error, "after_sample_error":after.as_ref().err().map(ToString::to_string),
        "cleanup_confirmed":cleaned, "backend_request_failures":null,
        "worker_lookup_latency_ns":null, "candidate_new_session_conversion":null,
        "unobserved_status":"NOT_MEASURED"}));
    measured?;
    after?;
    discovery_cleanup?;
    mapping_cleanup?;
    Ok(())
}
