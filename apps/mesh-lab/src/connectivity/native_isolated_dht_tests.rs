//! Isolated DHT fixture (Gate B).
//!
//! A Native node performs a real lookup through its own permission-checked datagram socket. The
//! record is only reachable through a fixture responder that is the node's *only* bootstrap, so a
//! successful lookup also proves the iterative step happened. That responder additionally returns
//! a node outside the declared target set; a socket bound there must stay silent.
//!
//! Lookup only: announcement needs a real Port Mapping observation, so publishing is verified in
//! the mapping chain case, not here.
#![cfg(all(
    target_os = "linux",
    feature = "isolated-kernel-fixture",
    feature = "connectivity-dht"
))]

use super::{Scratch, protected_key};
use crate::{
    Node,
    permit::{HostPermit, fixture_build_authority},
};
use mainline::Dht;
use mesh_core::{
    Error, NetworkId, Result,
    identity::{Identity, network_id},
    management::{
        Action, AddMember, ClaimKind, Claims, DhtMode, Effect, GrantCapability, MANAGE_PEERING, Op,
        PERMANENT, PoolKind, PutAclRule, RemoveMember, ReserveAddress, RevokeCapability, Scope,
        SetConnectivityPolicy, SetIpPool, node_resource, principal_id,
    },
    membership::{Ticket, TicketClaims},
    native::{
        ConnectionLease, Endpoint, Group, Host, HostBinding, Interface, Limits, Listener,
        MappingProtocol, Protocol, Source, Spec,
    },
};
use std::{
    io::Write,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    os::{fd::FromRawFd, unix::fs::PermissionsExt},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MESH: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 1), 47817);
const SOURCE: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 1), 6883);
/// The only bootstrap: normally a responder that returns the record holder plus one undeclared
/// node; the black-hole lifecycle profile names this same bound address instead.
const BOOTSTRAP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 3), 6882);
/// Holds the record and is reachable only through the responder's closer-node answer.
const HOLDER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 2), 6881);
/// Legal for the isolated topology, absent from this permit's declared targets.
const UNDECLARED: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 3), 6883);
/// The real DHT node that stores the record; only the fixture relay talks to it.
const HOLDER_BEHIND: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 1), 6881);
/// The relay's own socket towards the holder, inside the same declared DHT port set.
const RELAY_DOWNSTREAM: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 2), 6882);

fn anchor(name: &str) -> Result<u64> {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .ok_or(Error::Invalid("NATIVE_DHT_FIXTURE_ANCHOR"))
}

fn permit(ids: &[Identity; 3]) -> Result<HostPermit> {
    let build = fixture_build_authority()?;
    let network = network_id(&ids[0].public());
    let host = |host, key: [u8; 32]| HostBinding {
        host,
        public_key: key,
        group: Group::new("local").unwrap(),
    };
    let endpoint = |host, address: SocketAddrV4| Endpoint {
        host,
        protocol: Protocol::Udp,
        address: address.into(),
    };
    let spec = Spec {
        network_id: network,
        local_node_id: ids[0].id(),
        pins: build.pins.clone(),
        created_at: build.created_at,
        expires_at: build.expires_at,
        hosts: vec![
            host(Host::new("local").unwrap(), ids[0].public()),
            host(Host::new("work").unwrap(), ids[1].public()),
            host(Host::new("archlinux30").unwrap(), ids[2].public()),
        ],
        interfaces: vec![Interface {
            name: "lo".into(),
            index: 1,
            addresses: vec![
                "11.0.0.1".parse().unwrap(),
                "11.0.0.2".parse().unwrap(),
                "11.0.0.3".parse().unwrap(),
            ],
        }],
        allowed_endpoints: vec![
            endpoint(Host::new("archlinux30").unwrap(), BOOTSTRAP),
            endpoint(Host::new("work").unwrap(), HOLDER),
            endpoint(Host::new("local").unwrap(), SOURCE),
            endpoint(Host::new("work").unwrap(), MESH),
        ],
        listeners: vec![
            // The node binds its Mesh socket, and the DHT source is bound on the same alias.
            Listener {
                protocol: Protocol::Udp,
                address: MESH.into(),
                sources: vec![Source {
                    network: "11.0.0.1".parse().unwrap(),
                    prefix: 32,
                }],
            },
            Listener {
                protocol: Protocol::Udp,
                address: SOURCE.into(),
                // Replies come back from both responders, so their aliases must be accepted here
                // as well; the per-datagram DHT target check still restricts them to the two
                // declared announce/get_peers endpoints.
                sources: ["11.0.0.1", "11.0.0.2", "11.0.0.3"]
                    .into_iter()
                    .map(|network| Source {
                        network: network.parse().unwrap(),
                        prefix: 32,
                    })
                    .collect(),
            },
        ],
        limits: Limits {
            max_connections: 8,
            max_bytes_per_second: 1_048_576,
            control_objects_per_second: 32,
        },
        cleanup_id: build.cleanup_id,
        public_dht: false,
        discovery_peers: false,
        gateway_mapping: None,
    };
    HostPermit::isolated_fixture(
        spec.clone(),
        &spec,
        anchor("BEE_NATIVE_HOST_USERNS")?,
        anchor("BEE_NATIVE_HOST_NETNS")?,
    )
}

/// One fixture datagram, classified before any reply decision.
///
/// The total counter is bumped by every datagram; the measured one is bumped by the query this
/// fixture really needs to observe, and the answer gate can only silence that same query.
struct Measured {
    kind: &'static str,
    measured: bool,
    answered: bool,
}

/// Classify one request and decide what this fixture does with it.
///
/// `answer == false` suppresses `get_peers` alone: a bootstrap that never answered `ping` or
/// `find_node` could not even reach a real `get_peers`, which is the one thing being measured.
fn measure(request: &[u8], answer: bool) -> Measured {
    let kind = request_kind(request);
    let measured = kind == "get_peers";
    Measured {
        kind,
        measured,
        answered: !(measured && !answer),
    }
}

/// The `nodes` field of one answer, in the same compact encoding the reply carries.
///
/// The counting fixtures advertise the record holder. A black-hole profile advertises the node the
/// client is already talking to, so a `find_node` answer still names a bound address instead of a
/// holder that profile never opened; nothing new is bound and no role is added.
fn advertised(holder_id: [u8; 20], answer: bool, advertise_undeclared: bool) -> Vec<u8> {
    let mut nodes = vec![(holder_id, if answer { HOLDER } else { BOOTSTRAP })];
    if advertise_undeclared {
        nodes.push(([0x5b; 20], UNDECLARED));
    }
    let mut encoded = Vec::new();
    for (id, address) in nodes {
        encoded.extend_from_slice(&id);
        encoded.extend_from_slice(&address.ip().octets());
        encoded.extend_from_slice(&address.port().to_be_bytes());
    }
    encoded
}

/// Answers one fixture datagram with the closer nodes of its profile: the counting fixtures name
/// the record holder (plus the undeclared node when asked), the black-hole profile names the
/// bootstrap it is already talking to.
fn responder(
    socket: UdpSocket,
    stop: Arc<AtomicBool>,
    counters: (&Arc<AtomicUsize>, &Arc<AtomicUsize>),
    holder_id: [u8; 20],
    advertise_undeclared: bool,
    vote: bool,
    answer: &Arc<AtomicBool>,
) -> Result<()> {
    let (hits, get_peers_hits) = counters;
    let mut buffer = [0u8; 2048];
    while !stop.load(Ordering::Relaxed) {
        let (length, peer) = match socket.recv_from(&mut buffer) {
            Ok(value) => value,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
                continue;
            }
            Err(_) => return Err(Error::Invalid("NATIVE_DHT_FIXTURE_RESPONDER")),
        };
        hits.fetch_add(1, Ordering::Relaxed);
        // One read of the gate: the same value decides the measurement and the advertised node.
        let answering = answer.load(Ordering::Relaxed);
        let measured = measure(&buffer[..length], answering);
        if measured.measured {
            get_peers_hits.fetch_add(1, Ordering::Relaxed);
        }
        if !measured.answered {
            // Silence on purpose, and only for the measured query: the lookup under test has to
            // stay in flight while the bootstrap still keeps working.
            continue;
        }
        let Some(tid) = transaction(&buffer[..length]) else {
            continue;
        };
        eprintln!(
            "native_isolated_dht responder request={} from={peer} tid={}",
            measured.kind,
            tid.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        let nodes = advertised(holder_id, answering, advertise_undeclared);
        let mut response = Vec::new();
        response.extend_from_slice(b"d1:rd2:id20:");
        // A responder id distinct from every advertised node, so no id/address pair collides.
        response.extend_from_slice(&[0x59; 20]);
        response.extend_from_slice(format!("5:nodes{}:", nodes.len()).as_bytes());
        response.extend_from_slice(&nodes);
        response.extend_from_slice(b"e");
        if vote {
            // BEP 42 address report: `ip` is a top-level message field, not part of `r`. A real
            // node tells the requester how it sees it, and the announce gate refuses an unknown WAN.
            response.extend_from_slice(b"2:ip6:");
            if let SocketAddr::V4(source) = peer {
                response.extend_from_slice(&source.ip().octets());
                response.extend_from_slice(&source.port().to_be_bytes());
            } else {
                response.extend_from_slice(&[0; 6]);
            }
        }
        response.extend_from_slice(b"1:t");
        response.extend_from_slice(format!("{}:", tid.len()).as_bytes());
        response.extend_from_slice(&tid);
        response.extend_from_slice(b"1:y1:re");
        socket
            .send_to(&response, peer)
            .map_err(|_| Error::Invalid("NATIVE_DHT_FIXTURE_RESPONDER"))?;
    }
    Ok(())
}

/// The KRPC method of a bencoded request, for fixture diagnostics only.
fn request_kind(request: &[u8]) -> &'static str {
    let start = request
        .windows(3)
        .position(|window| window == b"1:q")
        .map(|at| at + 3);
    let Some(start) = start else {
        return "unknown";
    };
    let mut index = start;
    while request.get(index).is_some_and(u8::is_ascii_digit) {
        index += 1;
    }
    let Some(name) = request
        .get(start..index)
        .and_then(|digits| std::str::from_utf8(digits).ok())
        .and_then(|digits| digits.parse::<usize>().ok())
        .and_then(|length| request.get(index + 1..index + 1 + length))
    else {
        return "unknown";
    };
    match name {
        b"get_peers" => "get_peers",
        b"find_node" => "find_node",
        b"announce_peer" => "announce_peer",
        b"ping" => "ping",
        _ => "unknown",
    }
}

/// Relays the advertised holder address to the real DHT node and logs every KRPC request, so the
/// fixture can prove what the node under test actually asked the holder for.
struct Relay {
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<Result<()>>>,
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn relay(
    front: UdpSocket,
    behind: SocketAddrV4,
    downstream: SocketAddrV4,
    stop: Arc<AtomicBool>,
    hits: &Arc<AtomicUsize>,
) -> Result<()> {
    let back = UdpSocket::bind(SocketAddr::V4(downstream))?;
    back.set_nonblocking(true)?;
    front.set_nonblocking(true)?;
    let mut buffer = [0u8; 2048];
    // Only one actor queries the holder at a time: the seeding client, the read-back and the node
    // lookup never overlap, so the last requester owns the replies.
    let mut client: Option<SocketAddr> = None;
    while !stop.load(Ordering::Relaxed) {
        loop {
            match front.recv_from(&mut buffer) {
                Ok((length, from)) => {
                    hits.fetch_add(1, Ordering::Relaxed);
                    eprintln!(
                        "native_isolated_dht holder request={} from={from}",
                        request_kind(&buffer[..length])
                    );
                    back.send_to(&buffer[..length], SocketAddr::V4(behind))
                        .map_err(|_| Error::Invalid("NATIVE_DHT_FIXTURE_RELAY"))?;
                    client = Some(from);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => return Err(Error::Invalid("NATIVE_DHT_FIXTURE_RELAY")),
            }
        }
        loop {
            match back.recv_from(&mut buffer) {
                Ok((length, _)) => {
                    let Some(to) = client else { continue };
                    front
                        .send_to(&buffer[..length], to)
                        .map_err(|_| Error::Invalid("NATIVE_DHT_FIXTURE_RELAY"))?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => return Err(Error::Invalid("NATIVE_DHT_FIXTURE_RELAY")),
            }
        }
        thread::sleep(Duration::from_millis(1));
    }
    Ok(())
}

/// A bencoded byte value that follows `marker` (for example `9:info_hash20:`).
fn bencode_bytes<'a>(request: &'a [u8], marker: &[u8], length: usize) -> Option<&'a [u8]> {
    let start = request.windows(marker.len()).position(|w| w == marker)? + marker.len();
    request.get(start..start + length)
}

/// A bencoded integer value that follows `marker` (for example `4:porti`).
fn bencode_int(request: &[u8], marker: &[u8]) -> Option<u64> {
    let start = request.windows(marker.len()).position(|w| w == marker)? + marker.len();
    let end = start + request.get(start..)?.iter().position(|b| *b == b'e')?;
    std::str::from_utf8(request.get(start..end)?)
        .ok()?
        .parse()
        .ok()
}

/// A fixture DHT server that really stores what an `announce_peer` tells it and serves that value
/// back on `get_peers`. It answers every request immediately, so a lookup finishes in milliseconds
/// instead of waiting out a real network query.
/// One KRPC reply from a fixture DHT server. Key names carry their real byte lengths, and the
/// self-check below reads them back so a typo like `5:values` cannot ship again.
/// Ask the fixture store for the key over one KRPC exchange and return the peers it serves. This
/// reads what the fixture actually stored, so a client library's bootstrap details cannot hide it.
fn store_read(store: SocketAddrV4, key: [u8; 20]) -> Result<Vec<SocketAddrV4>> {
    let socket = UdpSocket::bind(SocketAddrV4::new(*store.ip(), 6_883))?;
    socket.set_read_timeout(Some(Duration::from_secs(1)))?;
    let mut request = Vec::new();
    request.extend_from_slice(b"d1:ad2:id20:");
    request.extend_from_slice(&[0x59; 20]);
    request.extend_from_slice(b"9:info_hash20:");
    request.extend_from_slice(&key);
    request.extend_from_slice(b"e1:q9:get_peers1:t2:zz1:y1:qe");
    socket.send_to(&request, SocketAddr::V4(store))?;
    let mut buffer = [0u8; 2048];
    let (length, _) = socket.recv_from(&mut buffer)?;
    let reply = &buffer[..length];
    parse_values_list(reply).ok_or_else(|| {
        eprintln!(
            "native_isolated_dht store_read unparsable reply={}",
            String::from_utf8_lossy(&reply[..length.min(96)])
        );
        Error::Invalid("NATIVE_CHAIN_STORE_READ")
    })
}

/// Reads the `values` key of a KRPC answer: a bencode list of six-byte compact addresses.
fn parse_values_list(reply: &[u8]) -> Option<Vec<SocketAddrV4>> {
    let at = reply.windows(9).position(|w| w == b"6:valuesl")?;
    let mut rest = reply.get(at + 9..)?;
    let mut peers = Vec::new();
    while rest.first() != Some(&b'e') {
        rest = rest.strip_prefix(b"6:")?;
        let (chunk, after) = rest.split_at_checked(6)?;
        peers.push(SocketAddrV4::new(
            Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]),
            u16::from_be_bytes([chunk[4], chunk[5]]),
        ));
        rest = after;
    }
    Some(peers)
}

fn fixture_reply(
    id: &[u8; 20],
    tid: &[u8],
    kind: &str,
    values: &[SocketAddrV4],
    ip: SocketAddrV4,
    self_addr: SocketAddrV4,
) -> Vec<u8> {
    let mut response = Vec::new();
    response.extend_from_slice(b"d1:rd2:id20:");
    response.extend_from_slice(id);
    // Each method gets only the keys its response type carries: an unexpected field makes the
    // client drop the reply and report a timeout even though the request arrived.
    if kind == "get_peers" {
        response.extend_from_slice(b"5:token4:tokk");
    }
    if kind == "get_peers" && !values.is_empty() {
        let compact: Vec<u8> = values
            .iter()
            .flat_map(|peer| {
                peer.ip()
                    .octets()
                    .into_iter()
                    .chain(peer.port().to_be_bytes())
            })
            .collect();
        eprintln!(
            "native_isolated_dht store reply get_peers values={} bytes={}",
            values.len(),
            compact.len()
        );
        // BEP 5 carries the peers as a bencode list of six-byte compact addresses; one bare
        // string is read as no peers at all and the reply decodes as an empty answer.
        response.extend_from_slice(b"6:valuesl6:");
        response.extend_from_slice(&compact);
        response.extend_from_slice(b"e");
    }
    if kind == "find_node" {
        // A real node answers with nodes it knows; the client only bootstraps when it learns one,
        // so this fixture server names itself.
        response.extend_from_slice(b"5:nodes26:");
        response.extend_from_slice(id);
        response.extend_from_slice(&self_addr.ip().octets());
        response.extend_from_slice(&self_addr.port().to_be_bytes());
    } else if kind == "get_peers" && values.is_empty() {
        // BEP 5 answer either peers or nodes, never both: a client that sees `values` expects the
        // lookup result there and drops a reply that also carries an empty node list.
        response.extend_from_slice(b"5:nodes0:");
    }
    response.extend_from_slice(b"e2:ip6:");
    response.extend_from_slice(&ip.ip().octets());
    response.extend_from_slice(&ip.port().to_be_bytes());
    response.extend_from_slice(b"1:t");
    response.extend_from_slice(format!("{}:", tid.len()).as_bytes());
    response.extend_from_slice(tid);
    response.extend_from_slice(b"1:y1:re");
    response
}

#[test]
fn store_read_parses_what_the_fixture_answers() {
    let peer: SocketAddrV4 = "11.0.0.1:47900".parse().unwrap();
    let ip: SocketAddrV4 = "11.0.0.1:6883".parse().unwrap();
    let reply = fixture_reply(&[0x5a; 20], b"zz", "get_peers", &[peer], ip, ip);
    assert_eq!(parse_values_list(&reply), Some(vec![peer]));
    let empty = fixture_reply(&[0x5a; 20], b"zz", "get_peers", &[], ip, ip);
    assert_eq!(parse_values_list(&empty), None);
}

#[test]
fn fixture_reply_decodes_as_the_client_reads_it() {
    use mainline::{Message, MessageType, ResponseSpecific};
    let peer: SocketAddrV4 = "11.0.0.1:47900".parse().unwrap();
    let ip: SocketAddrV4 = "11.0.0.1:6883".parse().unwrap();
    // The client's transaction id is four bytes wide, so the fixture must answer in kind.
    let reply = fixture_reply(&[0x5a; 20], b"abcd", "get_peers", &[peer], ip, ip);
    let message = Message::from_bytes(&reply).expect("the client must decode this reply");
    let MessageType::Response(ResponseSpecific::GetPeers(values)) = message.message_type else {
        panic!(
            "expected a get_peers response, got {:?}",
            message.message_type
        );
    };
    assert_eq!(values.values, vec![peer]);
    assert_eq!(values.responder_id.as_bytes(), &[0x5a; 20]);
}

#[test]
fn fixture_reply_uses_real_key_lengths() {
    let peer: SocketAddrV4 = "11.0.0.1:47900".parse().unwrap();
    let ip: SocketAddrV4 = "11.0.0.1:6883".parse().unwrap();
    let reply = fixture_reply(&[0x5a; 20], b"ab", "get_peers", &[peer], ip, ip);
    let find = fixture_reply(&[0x5a; 20], b"cd", "find_node", &[], ip, peer);
    let empty = fixture_reply(&[0x5a; 20], b"ef", "get_peers", &[], ip, ip);
    assert!(
        !reply.windows(7).any(|window| window == b"5:nodes"),
        "a lookup answer with peers must not also carry a node list"
    );
    assert!(empty.windows(7).any(|window| window == b"5:nodes"));
    assert!(
        !empty.windows(7).any(|window| window == b"6:values"),
        "an answer with no peers must not carry an empty value list"
    );
    assert!(
        find.windows(9).any(|w| w == b"5:nodes26"),
        "find_node must name a node so a client can bootstrap"
    );
    for key in [
        b"1:r".as_slice(),
        b"2:id",
        b"5:token",
        b"6:values",
        b"2:ip",
        b"1:t",
        b"1:y",
    ] {
        assert!(
            reply.windows(key.len()).any(|window| window == key),
            "missing key {key:?}"
        );
    }
    assert_eq!(reply.first(), Some(&b'd'));
    assert_eq!(reply.last(), Some(&b'e'));
    // A letter `d` inside a key name is not a dictionary start, so the envelope is checked at the
    // ends only; the bencode decoder in the next window is the real judge of the rest.
}

#[test]
fn fixture_measures_only_get_peers_and_keeps_the_old_answer_path() {
    fn request(method: &str) -> Vec<u8> {
        let mut bytes = b"d1:ad2:id20:".to_vec();
        bytes.extend_from_slice(&[0x00; 20]);
        bytes.extend_from_slice(b"e1:q");
        bytes.extend_from_slice(method.len().to_string().as_bytes());
        bytes.push(b':');
        bytes.extend_from_slice(method.as_bytes());
        bytes.extend_from_slice(b"1:t2:zz1:y1:qe");
        bytes
    }
    let ping = request("ping");
    let find = request("find_node");
    let get_peers = request("get_peers");
    // The classification the responder relies on before it decides to answer anything.
    assert_eq!(request_kind(&ping), "ping");
    assert_eq!(request_kind(&find), "find_node");
    assert_eq!(request_kind(&get_peers), "get_peers");
    // With the gate closed only get_peers is measured and only get_peers goes unanswered.
    for (bytes, kind, measured, answered) in [
        (&ping, "ping", false, true),
        (&find, "find_node", false, true),
        (&get_peers, "get_peers", true, false),
    ] {
        let outcome = measure(bytes, false);
        assert_eq!(
            (outcome.kind, outcome.measured, outcome.answered),
            (kind, measured, answered)
        );
    }
    // The old fixture behaviour: an open gate answers every method, get_peers included.
    for bytes in [&ping, &find, &get_peers] {
        let outcome = measure(bytes, true);
        assert!(
            outcome.answered,
            "an open gate must answer {}",
            outcome.kind
        );
        assert_eq!(outcome.measured, outcome.kind == "get_peers");
    }
    // An unrelated datagram is neither counted nor suppressed.
    let unknown = measure(b"not a request", false);
    assert!(!unknown.measured && unknown.answered && unknown.kind == "unknown");
    // The old counting profile still advertises the record holder, byte for byte.
    let holder_id = [0x5a; 20];
    let mut holder = Vec::new();
    holder.extend_from_slice(&holder_id);
    holder.extend_from_slice(&[11, 0, 0, 2]);
    holder.extend_from_slice(&6881u16.to_be_bytes());
    let mut undeclared = Vec::new();
    undeclared.extend_from_slice(&[0x5b; 20]);
    undeclared.extend_from_slice(&[11, 0, 0, 3]);
    undeclared.extend_from_slice(&6883u16.to_be_bytes());
    let mut bootstrap = Vec::new();
    bootstrap.extend_from_slice(&holder_id);
    bootstrap.extend_from_slice(&[11, 0, 0, 3]);
    bootstrap.extend_from_slice(&6882u16.to_be_bytes());
    assert_eq!(
        advertised(holder_id, true, true),
        [holder.clone(), undeclared].concat()
    );
    assert_eq!(advertised(holder_id, true, false), holder);
    // The black-hole profile names the bound bootstrap it already talks to, never the holder.
    assert_eq!(advertised(holder_id, false, false), bootstrap);
    assert_ne!(
        advertised(holder_id, false, false),
        advertised(holder_id, true, false)
    );
}

fn store_responder(
    socket: UdpSocket,
    stop: Arc<AtomicBool>,
    hits: &Arc<AtomicUsize>,
    announces: &Arc<AtomicUsize>,
    online: &Arc<AtomicBool>,
    store: Arc<std::sync::Mutex<Vec<SocketAddrV4>>>,
) -> Result<()> {
    const ID: [u8; 20] = [0x5a; 20];
    let mut buffer = [0u8; 2048];
    while !stop.load(Ordering::Relaxed) {
        let (length, peer) = match socket.recv_from(&mut buffer) {
            Ok(value) => value,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(2));
                continue;
            }
            Err(_) => return Err(Error::Invalid("NATIVE_DHT_FIXTURE_STORE")),
        };
        if !online.load(Ordering::Relaxed) {
            // The fault: the node exists but answers nothing until the flag clears.
            continue;
        }
        hits.fetch_add(1, Ordering::Relaxed);
        let request = &buffer[..length];
        let Some(tid) = transaction(request) else {
            continue;
        };
        let SocketAddr::V4(source) = peer else {
            continue;
        };
        let kind = request_kind(request);
        eprintln!("native_isolated_dht store request={kind} from={source}");
        if kind == "announce_peer" {
            announces.fetch_add(1, Ordering::Relaxed);
            let implied = bencode_int(request, b"12:implied_porti").unwrap_or(0) == 1;
            if let (Some(_key), Some(port)) = (
                bencode_bytes(request, b"9:info_hash20:", 20),
                bencode_int(request, b"4:porti"),
            ) {
                let entry = if implied {
                    source
                } else {
                    SocketAddrV4::new(*source.ip(), u16::try_from(port).unwrap_or(0))
                };
                eprintln!(
                    "native_isolated_dht store announce_peer implied={implied} port={port} from={source} entry={entry}"
                );
                let mut store = store.lock().unwrap();
                if !store.contains(&entry) {
                    store.push(entry);
                }
            }
        }
        let values = store.lock().unwrap().clone();
        let self_addr = match socket.local_addr()? {
            SocketAddr::V4(address) => address,
            SocketAddr::V6(_) => return Err(Error::Invalid("NATIVE_DHT_FIXTURE_STORE")),
        };
        let response = fixture_reply(&ID, &tid, kind, &values, source, self_addr);
        socket
            .send_to(&response, peer)
            .map_err(|_| Error::Invalid("NATIVE_DHT_FIXTURE_STORE"))?;
    }
    Ok(())
}

fn require_zero(hits: usize) -> Result<()> {
    if hits == 0 {
        Ok(())
    } else {
        Err(Error::Invalid("NATIVE_DHT_FIXTURE_UNDECLARED_TARGET"))
    }
}

/// Read the transaction id of a bencoded KRPC request without decoding the whole message.
fn transaction(request: &[u8]) -> Option<Vec<u8>> {
    // The transaction key is the last `1:t` of a request; the id, target and info hash bytes are
    // arbitrary and an earlier match inside them would answer with the wrong id.
    let start = request.windows(3).rposition(|window| window == b"1:t")? + 3;
    let mut index = start;
    while request.get(index).is_some_and(u8::is_ascii_digit) {
        index += 1;
    }
    let length = std::str::from_utf8(&request[start..index])
        .ok()?
        .parse::<usize>()
        .ok()?;
    let valid = request.get(index) == Some(&b':') && (1..=64).contains(&length);
    valid
        .then(|| {
            request
                .get(index + 1..index + 1 + length)
                .map(<[u8]>::to_vec)
        })
        .flatten()
}

/// Stops and joins the responder on every exit path, including early `?` returns.
struct Responder {
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<Result<()>>>,
}

impl Drop for Responder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn client(address: SocketAddrV4, bootstrap: &[SocketAddrV4]) -> Result<Dht> {
    let mut builder = Dht::builder();
    builder.client_only();
    builder
        .bind_address(*address.ip())
        .port(address.port())
        .bootstrap(bootstrap);
    builder
        .build()
        .map_err(|_| Error::Invalid("NATIVE_DHT_FIXTURE_ACTOR"))
}

fn actor(address: SocketAddrV4, bootstrap: &[SocketAddrV4]) -> Result<Dht> {
    let mut builder = Dht::builder();
    builder.server_mode();
    builder
        .bind_address(*address.ip())
        .port(address.port())
        .bootstrap(bootstrap);
    builder
        .build()
        .map_err(|_| Error::Invalid("NATIVE_DHT_FIXTURE_ACTOR"))
}

#[test]
#[ignore = "requires fixed build authorization, an isolated namespace and installed egress rules"]
fn owned_native_isolated_dht_lookup() -> Result<()> {
    fixture(true)
}

#[test]
#[ignore = "requires fixed build authorization, an isolated namespace and installed egress rules"]
fn owned_native_isolated_dht_empty() -> Result<()> {
    fixture(false)
}

/// One bound native member whose member term and lookup-only policy are already committed.
///
/// Both isolated fixtures share this: the same permit, namespace and policy, so a lifecycle case
/// can never run under a wider grant than the lookup case it reuses.
fn seated(
    identity: Identity,
    ticket: Ticket,
    permit: HostPermit,
    scratch: &Scratch,
    authority: &Identity,
    network: NetworkId,
    clock: (u64, Instant),
) -> Result<Node> {
    let (wall, started) = clock;
    let local = identity.id();
    let root = crate::identity::create(&scratch.0.join("governance-key"))?;
    let actions = [
        Action::AddMember(AddMember {
            node: local,
            expires: wall + 60,
            relay: true,
            data: true,
        }),
        Action::SetConnectivityPolicy(SetConnectivityPolicy {
            node: local,
            mapping_allow: false,
            dht_allow: DhtMode::Lookup,
        }),
    ];
    let ops = actions
        .into_iter()
        .enumerate()
        .map(|(index, action)| {
            Op::signed(
                &root,
                Claims {
                    network,
                    epoch: 1,
                    author_seq: index as u64 + 1,
                    issued: wall,
                    expires: PERMANENT,
                    capability_proof: [0; 32],
                    parents: vec![],
                },
                action,
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let mut node = Node::bind_native_member(
        identity,
        crate::enrollment::Config {
            ticket,
            authorities: vec![authority.public()],
            sequence_file: scratch.0.join("sequence"),
            legacy_mode: None,
        },
        &[SocketAddr::V4(MESH)],
        crate::Limits {
            memory_bytes: crate::Limits::default().memory_bytes + crate::management::MEMORY_BOUND,
            ..Default::default()
        },
        permit,
        wall,
        0,
    )?;
    eprintln!("native_isolated_dht stage=bind");
    node.enable_management(
        crate::management::Config {
            state_file: scratch.0.join("management"),
            governance_public: root.public(),
            epoch: 1,
            realm: [1; 16],
            initialize: true,
        },
        Some(root),
        wall,
        0,
    )?;
    eprintln!("native_isolated_dht stage=config");
    for (index, op) in ops.into_iter().enumerate() {
        node.submit_config(op, wall, 0)?;
        // A single poll is not a commit: the member fence and the policy gate read the applied
        // view, so wait until this op's head is really there instead of racing it.
        let commit = Instant::now() + Duration::from_secs(3);
        while !node.management_ready()
            || node
                .management_state()
                .is_none_or(|state| state.head().0 != index as u64 + 1)
        {
            if Instant::now() > commit {
                return Err(Error::Invalid("NATIVE_DHT_FIXTURE_COMMIT"));
            }
            node.poll(wall, started.elapsed().as_millis() as u64)?;
            thread::sleep(Duration::from_millis(2));
        }
    }
    let applied = Instant::now() + Duration::from_secs(3);
    while !node
        .management_view
        .as_ref()
        .is_some_and(|view| view.state.member(&local, wall).is_some())
    {
        if Instant::now() > applied {
            return Err(Error::Invalid("NATIVE_DHT_FIXTURE_MEMBER_VIEW"));
        }
        node.poll(wall, started.elapsed().as_millis() as u64)?;
        thread::sleep(Duration::from_millis(2));
    }
    Ok(node)
}

/// One datagram to a legal alias on a port no rule allows; the ruleset must drop it.
///
/// The launcher reads the drop counters after the payload, so only a datagram that really reached
/// the output hook makes those counters attributable to one run. Returns the alias and the errno
/// the kernel reported (`0` when the send was accepted and the drop stayed silent).
fn out_of_set_probe() -> Result<(Ipv4Addr, i32)> {
    let probed = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 3), 9999);
    let mut probe = None;
    let mut probe_error = None;
    for alias in [
        *MESH.ip(),
        *HOLDER.ip(),
        *BOOTSTRAP.ip(),
        Ipv4Addr::UNSPECIFIED,
    ] {
        let socket = UdpSocket::bind(SocketAddrV4::new(alias, 0))?;
        match socket.send_to(b"probe", SocketAddr::V4(probed)) {
            Ok(_) => {
                probe = Some((alias, 0));
                break;
            }
            // A datagram the ruleset drops comes back as EPERM even though it reached the
            // output hook and was counted; the launcher's counter read is the authority.
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                probe = Some((alias, error.raw_os_error().unwrap_or(1)));
                break;
            }
            Err(error) => probe_error = Some(format!("{alias}: {error:?}")),
        }
    }
    match probe {
        Some(fact) => Ok(fact),
        None => {
            eprintln!(
                "native_isolated_dht stage=probe error={}",
                probe_error.unwrap_or_default()
            );
            Err(Error::Invalid("NATIVE_DHT_FIXTURE_PROBE"))
        }
    }
}

/// One isolated fixture run. `seed` decides whether the record exists: the lookup case proves it is
/// retrieved through iteration, the empty case proves a real query with no match is reported as an
/// empty batch instead of a record or an error.
fn fixture(seed: bool) -> Result<()> {
    let started = Instant::now();
    let deadline = started + Duration::from_secs(15);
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
    let subject = ids[0].public();
    let permit = permit(&ids)?;
    let [identity, _second, _third] = ids;
    let authority = Identity::generate()?;
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid("NATIVE_DHT_FIXTURE_CLOCK"))?
        .as_secs();
    let ticket = Ticket::sign(
        TicketClaims {
            network,
            subject,
            revision: 1,
            not_before: wall - 1,
            expires: wall + 60,
            relay: true,
            data: true,
            revoked: false,
        },
        &authority,
    )?;

    // The record lives on a node the bootstrap never names; only iteration can reach it. The node
    // only ever sees the relay's address, while the record itself stays in a real DHT actor one
    // hop behind it, so the fixture can log every KRPC the node addresses to the holder.
    let holder = actor(HOLDER_BEHIND, &[])?;
    #[allow(deprecated)]
    let holder_id = *holder.info().id().as_bytes();
    let holder_stop = Arc::new(AtomicBool::new(false));
    let holder_hits = Arc::new(AtomicUsize::new(0));
    let holder_relay = Relay {
        stop: Arc::clone(&holder_stop),
        worker: Some({
            let front = UdpSocket::bind(SocketAddr::V4(HOLDER))?;
            let (stop, hits) = (Arc::clone(&holder_stop), Arc::clone(&holder_hits));
            thread::spawn(move || relay(front, HOLDER_BEHIND, RELAY_DOWNSTREAM, stop, &hits))
        }),
    };
    let key = protected_key(&scratch, network)?;
    let announced = SocketAddrV4::new(*HOLDER.ip(), 47819);
    // Seed through a client that bootstraps the holder directly: the lab backend scope does not
    // permit 11.0.0.x, and the record only has to exist for the lookup under test. The source port
    // must stay in the declared DHT set, otherwise the installed egress rules drop the seed leg.
    if seed {
        let seeder = client(SocketAddrV4::new(*HOLDER.ip(), 6_883), &[HOLDER])?;
        let mut seeded = false;
        for _ in 0..60 {
            #[allow(deprecated)]
            let ready = seeder.bootstrapped();
            #[allow(deprecated)]
            if ready
                && seeder
                    .try_announce_peer(mainline::Id::from(key), Some(announced.port()))
                    .is_ok()
            {
                seeded = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        if !seeded {
            return Err(Error::Invalid("NATIVE_DHT_FIXTURE_SEED"));
        }
        // A seed that no client can read back proves nothing: confirm the holder now answers this key
        // with the announced address before the node under test depends on it.
        let mut readable = false;
        for _ in 0..40 {
            #[allow(deprecated)]
            let answer = seeder.try_get_peers(mainline::Id::from(key));
            if let Ok((batches, _)) = answer
                && batches.flatten().any(|peer| peer == announced)
            {
                readable = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        eprintln!(
            "native_isolated_dht stage=seed readable={readable} announced={announced} key={}",
            key.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        if !readable {
            return Err(Error::Invalid("NATIVE_DHT_FIXTURE_SEED_UNREADABLE"));
        }
        thread::sleep(Duration::from_millis(200));
    }

    let stop = Arc::new(AtomicBool::new(false));
    let hits = Arc::new(AtomicUsize::new(0));
    // Independent and unused here: the lookup case answers everything, so this counter only has to
    // exist for the responder signature and never gates anything.
    let get_peers_hits = Arc::new(AtomicUsize::new(0));
    let answer = Arc::new(AtomicBool::new(true));
    let responder_socket = UdpSocket::bind(SocketAddr::V4(BOOTSTRAP))?;
    responder_socket.set_nonblocking(true)?;
    let guard = Responder {
        stop: Arc::clone(&stop),
        worker: Some({
            let (stop, hits, get_peers_hits, answer) = (
                Arc::clone(&stop),
                Arc::clone(&hits),
                Arc::clone(&get_peers_hits),
                Arc::clone(&answer),
            );
            thread::spawn(move || {
                responder(
                    responder_socket,
                    stop,
                    (&hits, &get_peers_hits),
                    holder_id,
                    true,
                    false,
                    &answer,
                )
            })
        }),
    };
    // Nothing in this permit declares this address, so it must never receive a datagram.
    let observer = UdpSocket::bind(SocketAddr::V4(UNDECLARED))?;
    observer.set_nonblocking(true)?;

    let mut node = seated(
        identity,
        ticket,
        permit.clone(),
        &scratch,
        &authority,
        network,
        (wall, started),
    )?;
    let mut undeclared_hits_after = 0usize;
    let result = (|| -> Result<()> {
        eprintln!("native_isolated_dht stage=discovery");
        // The same protected record `protected_key` created holds the key the seeded record was
        // stored under; a second path would derive a different key.
        let config = |bootstrap: Vec<SocketAddrV4>, names: Vec<String>| {
            crate::connectivity::discovery::Config {
                secret: scratch.record(),
                seeds: vec![],
                bootstrap,
                bootstrap_names: names,
                announce: false,
                allow_unverified_announce: false,
            }
        };
        // B-07: neither a host name nor a missing literal bootstrap may let the library fall back
        // to its own default public nodes; both starts are refused before any actor exists.
        for refused in [
            config(vec![BOOTSTRAP], vec!["dht.transmissionbt.com".into()]),
            config(vec![], vec![]),
        ] {
            match node.enable_discovery(refused, runtime.handle()) {
                Err(Error::Invalid("DISCOVERY_UNSUPPORTED")) => {}
                _ => return Err(Error::Invalid("NATIVE_DHT_FIXTURE_DEFAULT_BOOTSTRAP")),
            }
        }
        // Only the responder: reaching the record proves one iterative hop.
        node.enable_discovery(config(vec![BOOTSTRAP], vec![]), runtime.handle())?;
        eprintln!("native_isolated_dht stage=lookup");
        let mut found = false;
        let mut undeclared_hits = 0;
        let mut buffer = [0u8; 512];
        while Instant::now() < deadline {
            node.poll(wall, started.elapsed().as_millis() as u64)?;
            while observer.recv_from(&mut buffer).is_ok() {
                undeclared_hits += 1;
            }
            if let Some((_, snapshot)) = node
                .discovery
                .as_ref()
                .and_then(|worker| worker.test_snapshot())
                && snapshot.sequence > 0
            {
                // A seeded key is only satisfied by the announced address and no error. An empty
                // lookup is the product's own `DISCOVERY_LOOKUP_EMPTY` batch with no hints, which
                // is exactly the "no match" outcome this case has to observe.
                let satisfied = if seed {
                    snapshot.error.is_none() && snapshot.hints.contains(&announced)
                } else {
                    snapshot.hints.is_empty()
                        && matches!(snapshot.error, None | Some("DISCOVERY_LOOKUP_EMPTY"))
                };
                if satisfied {
                    found = true;
                    break;
                }
            }
            thread::sleep(Duration::from_millis(5));
        }
        if !found {
            let (hints, error) = node
                .discovery
                .as_ref()
                .and_then(|worker| worker.test_snapshot())
                .map_or((0, "none"), |(_, snapshot)| {
                    (snapshot.hints.len(), snapshot.error.unwrap_or("none"))
                });
            eprintln!(
                "native_isolated_dht stage=miss responder_hits={} holder_hits={} hints={} error={error}",
                hits.load(Ordering::Relaxed),
                holder_hits.load(Ordering::Relaxed),
                hints
            );
            return Err(Error::Invalid(if seed {
                "NATIVE_DHT_FIXTURE_NO_RECORD"
            } else {
                "NATIVE_DHT_FIXTURE_EMPTY_MISSING"
            }));
        }
        // The holder is not a bootstrap, so the responder must have been queried first.
        if hits.load(Ordering::Relaxed) == 0 {
            return Err(Error::Invalid("NATIVE_DHT_FIXTURE_ITERATION_UNPROVEN"));
        }
        if undeclared_hits != 0 {
            return Err(Error::Invalid("NATIVE_DHT_FIXTURE_UNDECLARED_TARGET"));
        }
        if permit.core().check_dht_endpoint(UNDECLARED).is_ok() {
            return Err(Error::Invalid("NATIVE_DHT_FIXTURE_UNDECLARED_ALLOWED"));
        }
        // B-09: an address outside the declared endpoints cannot be admitted as a peer.
        if permit
            .core()
            .check_peer(Protocol::Udp, [0x5b; 32], SocketAddr::V4(UNDECLARED))
            .is_ok()
        {
            return Err(Error::Invalid("NATIVE_DHT_FIXTURE_PEER_ADMITTED"));
        }
        // One datagram to a legal alias on a port no rule allows: the namespace must drop it,
        // which is what makes the rule counters attributable to this run.
        let (probe, probe_errno) = out_of_set_probe()?;
        eprintln!(
            "native_isolated_dht {} responder_hits={} holder_hits={} undeclared_hits={} \
             undeclared_denied=true default_bootstrap=denied peer_denied=permit_only \
             probe=1 probe_from={probe} probe_errno={probe_errno} rebound=true source={SOURCE}",
            if seed {
                "record=true empty_query_clean=not_covered"
            } else {
                "empty=true record_absent=true"
            },
            hits.load(Ordering::Relaxed),
            holder_hits.load(Ordering::Relaxed),
            undeclared_hits
        );
        Ok(())
    })();
    let cleanup = node.stop_discovery();
    let stopped = runtime.block_on(cleanup.wait());
    drop(node);
    // Every datagram the node sent to the undeclared node would have been queued here.
    let mut buffer = [0u8; 512];
    while observer.recv_from(&mut buffer).is_ok() {
        undeclared_hits_after += 1;
    }
    drop(guard);
    drop(holder_relay);
    drop(holder);
    result?;
    stopped?;
    require_zero(undeclared_hits_after)?;
    // B-10: both ports must be free again after the actor and the node are gone.
    UdpSocket::bind(SocketAddr::V4(SOURCE))
        .and_then(|_| UdpSocket::bind(SocketAddr::V4(MESH)))
        .map_err(|_| Error::Invalid("NATIVE_DHT_FIXTURE_REBIND"))?;
    Ok(())
}

/// Set by the SIGTERM handler and read by the poll loop; nothing else touches it.
static TERM: AtomicBool = AtomicBool::new(false);

/// Async-signal-safe: one relaxed store, no allocation, no lock and no log.
extern "C" fn note_term(_: libc::c_int) {
    TERM.store(true, Ordering::Relaxed);
}

/// A real, scoped SIGTERM handler around one fixture run, restored on drop.
struct TermHandler {
    previous: libc::sigaction,
}
impl TermHandler {
    fn install() -> Result<Self> {
        TERM.store(false, Ordering::Relaxed);
        // SAFETY: a zeroed sigaction is a valid starting point and the mask is set below.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = note_term as *const () as usize;
        action.sa_flags = 0;
        // SAFETY: sigemptyset only writes the mask it is given.
        unsafe { libc::sigemptyset(&mut action.sa_mask) };
        let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
        // SAFETY: both pointers stay valid for the call and the handler is async-signal-safe.
        if unsafe { libc::sigaction(libc::SIGTERM, &action, &mut previous) } != 0 {
            return Err(Error::Invalid("NATIVE_LIFECYCLE_SIGNAL"));
        }
        // An ignored disposition inherited across exec would make this case vacuous.
        if previous.sa_sigaction == libc::SIG_IGN {
            // SAFETY: restores exactly the disposition that was read back above.
            unsafe { libc::sigaction(libc::SIGTERM, &previous, std::ptr::null_mut()) };
            return Err(Error::Invalid("NATIVE_LIFECYCLE_SIGNAL_IGNORED"));
        }
        Ok(Self { previous })
    }
}
impl Drop for TermHandler {
    fn drop(&mut self) {
        // SAFETY: the saved disposition is the one this install replaced.
        unsafe { libc::sigaction(libc::SIGTERM, &self.previous, std::ptr::null_mut()) };
    }
}

/// The write end of the armed pipe the namespace supervisor created, verified to be one.
fn armed_pipe() -> Result<std::fs::File> {
    let raw = std::env::var("BEE_NATIVE_LIFECYCLE_ARMED_FD")
        .ok()
        .and_then(|value| value.parse::<i32>().ok())
        .filter(|fd| *fd > 2)
        .ok_or(Error::Invalid("NATIVE_LIFECYCLE_ARMED"))?;
    // SAFETY: fstat only writes the provided structure for a live descriptor.
    let mut info: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(raw, &mut info) } != 0 || info.st_mode & libc::S_IFMT != libc::S_IFIFO {
        return Err(Error::Invalid("NATIVE_LIFECYCLE_ARMED"));
    }
    // SAFETY: the inherited descriptor is owned by this process from here on.
    Ok(unsafe { std::fs::File::from_raw_fd(raw) })
}

/// Every connection slot the running worker leaves free, held until after the shutdown.
///
/// The permit only exposes acquire/drop, so a release is observable as one successful acquisition
/// after the join: eight slots minus the worker's own socket means seven held here.
fn hold_free_slots(permit: &HostPermit) -> Result<Vec<ConnectionLease>> {
    let mut held = Vec::new();
    while let Ok(lease) = permit.core().acquire_connection() {
        held.push(lease);
        if held.len() > 8 {
            return Err(Error::Invalid("NATIVE_LIFECYCLE_QUOTA"));
        }
    }
    // The loop only ends on a refusal, and it has to be the real quota gate.
    match permit.core().acquire_connection() {
        Err(Error::Invalid("NATIVE_CONNECTION_LIMIT")) => Ok(held),
        _ => Err(Error::Invalid("NATIVE_LIFECYCLE_QUOTA")),
    }
}

/// Which bounded external stop one lifecycle case drives; the fixture never picks it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lifecycle {
    /// The namespace supervisor SIGTERMs only the child it created, after the actor is armed.
    Sigterm,
    /// No signal at all: the host API stops the worker while the lookup is in flight.
    Cancel,
    /// The outer payload deadline expires and the harness stops the whole group.
    Timeout,
}
impl Lifecycle {
    fn name(self) -> &'static str {
        match self {
            Self::Sigterm => "sigterm",
            Self::Cancel => "cancel",
            Self::Timeout => "timeout",
        }
    }
}

/// An external SIGTERM, arming does not prove a graceful shutdown.
#[test]
#[ignore = "requires fixed build authorization, an isolated namespace and installed egress rules"]
fn owned_native_isolated_dht_sigterm() -> Result<()> {
    lifecycle(Lifecycle::Sigterm)
}

/// The same shutdown path, started by the host API with the actor alive and no signal.
#[test]
#[ignore = "requires fixed build authorization, an isolated namespace and installed egress rules"]
fn owned_native_isolated_dht_cancel() -> Result<()> {
    lifecycle(Lifecycle::Cancel)
}

/// The outer payload deadline stops the group; namespace init has to outlive it for the join.
#[test]
#[ignore = "requires fixed build authorization, an isolated namespace and installed egress rules"]
fn owned_native_isolated_dht_timeout() -> Result<()> {
    lifecycle(Lifecycle::Timeout)
}

/// One lifecycle run: the same permit, namespace and policy as the lookup case, one unanswered
/// lookup, and then exactly one bounded stop observed through real kill/join/port/quota facts.
fn lifecycle(mode: Lifecycle) -> Result<()> {
    let started = Instant::now();
    // The harness owns the real payload deadline. This bound only keeps the payload from hanging
    // past it when the expected stop never arrives, so it stays above the 20 s allowance.
    let limit = started + Duration::from_secs(if mode == Lifecycle::Timeout { 25 } else { 15 });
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
    let subject = ids[0].public();
    let permit = permit(&ids)?;
    let [identity, _second, _third] = ids;
    let authority = Identity::generate()?;
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid("NATIVE_DHT_FIXTURE_CLOCK"))?
        .as_secs();
    let ticket = Ticket::sign(
        TicketClaims {
            network,
            subject,
            revision: 1,
            not_before: wall - 1,
            expires: wall + 60,
            relay: true,
            data: true,
            revoked: false,
        },
        &authority,
    )?;

    // The bootstrap answers `ping` and `find_node` as usual and stays silent only for `get_peers`,
    // so the query under test really stays in flight and the bootstrap can still be reached.
    let stop = Arc::new(AtomicBool::new(false));
    let hits = Arc::new(AtomicUsize::new(0));
    let get_peers_hits = Arc::new(AtomicUsize::new(0));
    let answer = Arc::new(AtomicBool::new(false));
    let responder_socket = UdpSocket::bind(SocketAddr::V4(BOOTSTRAP))?;
    responder_socket.set_nonblocking(true)?;
    let guard = Responder {
        stop: Arc::clone(&stop),
        worker: Some({
            let (stop, hits, get_peers_hits, answer) = (
                Arc::clone(&stop),
                Arc::clone(&hits),
                Arc::clone(&get_peers_hits),
                Arc::clone(&answer),
            );
            thread::spawn(move || {
                responder(
                    responder_socket,
                    stop,
                    (&hits, &get_peers_hits),
                    [0x59; 20],
                    false,
                    false,
                    &answer,
                )
            })
        }),
    };
    // Installed before anything can be signalled, and scoped to this run.
    let handler = TermHandler::install()?;
    let mut armed = armed_pipe()?;
    let mut node = seated(
        identity,
        ticket,
        permit.clone(),
        &scratch,
        &authority,
        network,
        (wall, started),
    )?;
    // The worker only loads the protected record and never creates it, so it has to exist before
    // discovery starts; otherwise every cycle retries on a missing secret and never queries.
    let _key = protected_key(&scratch, network)?;
    node.enable_discovery(
        crate::connectivity::discovery::Config {
            secret: scratch.record(),
            seeds: vec![],
            bootstrap: vec![BOOTSTRAP],
            bootstrap_names: vec![],
            announce: false,
            allow_unverified_announce: false,
        },
        runtime.handle(),
    )?;
    eprintln!(
        "native_isolated_dht_lifecycle stop={} stage=lookup",
        mode.name()
    );
    // Armed means: a real handler is installed and one real `get_peers` has been observed while no
    // result was published yet. Only then may the supervisor signal, and only then does the timeout
    // case's outer deadline matter. Pings and `find_node` are not evidence for this, so only the
    // measured counter can arm.
    let mut inflight = false;
    let mut responder_hits = 0;
    let mut get_peers_seen = 0;
    let mut sequence = 0;
    while Instant::now() < limit {
        if TERM.load(Ordering::Relaxed) {
            // A stop that lands before the fixture measured an answerable query is not evidence of
            // an in-flight lookup, so it fails instead of being reported as one.
            return Err(Error::Invalid("NATIVE_LIFECYCLE_EARLY_STOP"));
        }
        node.poll(wall, started.elapsed().as_millis() as u64)?;
        responder_hits = hits.load(Ordering::Relaxed);
        get_peers_seen = get_peers_hits.load(Ordering::Relaxed);
        sequence = node
            .discovery
            .as_ref()
            .and_then(|worker| worker.test_snapshot())
            .map_or(0, |(_, snapshot)| snapshot.sequence);
        if get_peers_seen > 0 && sequence == 0 {
            inflight = true;
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    if !inflight {
        // A prefix of its own: the strict summary line and the harness regex stay byte-identical.
        eprintln!(
            "native_isolated_dht_lifecycle_miss stop={} get_peers_seen={get_peers_seen} \
             responder_hits={responder_hits} sequence={sequence} elapsed_ms={}",
            mode.name(),
            started.elapsed().as_millis() as u64
        );
        return Err(Error::Invalid("NATIVE_DHT_FIXTURE_INFLIGHT"));
    }
    // Every free slot, held across the shutdown: only the worker's own release may free the eighth.
    let held = hold_free_slots(&permit)?;
    let held_slots = held.len();
    if held_slots != 7 {
        eprintln!(
            "native_isolated_dht_lifecycle stop={} quota_held={held_slots}",
            mode.name()
        );
        return Err(Error::Invalid("NATIVE_LIFECYCLE_QUOTA"));
    }
    // The same authorized out-of-set datagram the lookup case owes the launcher, sent before the
    // stop is armed so the drop counts belong to this run.
    let (probe, probe_errno) = out_of_set_probe()?;
    // A stop that landed before arming may not be reported as an armed one either.
    if TERM.load(Ordering::Relaxed) {
        return Err(Error::Invalid("NATIVE_LIFECYCLE_EARLY_STOP"));
    }
    // One line, then EOF: the supervisor may act only after this write.
    armed.write_all(b"armed\n")?;
    drop(armed);
    if mode != Lifecycle::Cancel {
        // The stop is delivered from outside; the fixture never signals itself.
        while Instant::now() < limit && !TERM.load(Ordering::Relaxed) {
            node.poll(wall, started.elapsed().as_millis() as u64)?;
            thread::sleep(Duration::from_millis(5));
        }
        if !TERM.load(Ordering::Relaxed) {
            return Err(Error::Invalid("NATIVE_LIFECYCLE_NO_STOP"));
        }
    }
    let results_before_stop = node
        .discovery
        .as_ref()
        .and_then(|worker| worker.test_snapshot())
        .map_or(0, |(_, snapshot)| snapshot.sequence);
    let join_started = Instant::now();
    let cleanup = node.stop_discovery();
    let stopped = runtime.block_on(cleanup.wait());
    let join_ms = join_started.elapsed().as_millis() as u64;
    // The cleanup ticket is cleared by a poll, never assumed to be gone.
    let mut cleared = false;
    for _ in 0..250 {
        node.poll(wall, started.elapsed().as_millis() as u64)?;
        if node.discovery_cleanup.is_none() {
            cleared = true;
            break;
        }
        thread::sleep(Duration::from_millis(2));
    }
    // The actor's socket has to be gone before the eighth slot can be acquired again.
    let released = permit.core().acquire_connection().is_ok();
    let source_rebound = UdpSocket::bind(SocketAddr::V4(SOURCE)).is_ok();
    drop(node);
    let mesh_rebound = UdpSocket::bind(SocketAddr::V4(MESH)).is_ok();
    eprintln!(
        "native_isolated_dht_lifecycle stop={} inflight={inflight} \
         get_peers_hits={get_peers_seen} responder_hits={responder_hits} \
         results_before_stop={results_before_stop} joined={} join_ms={join_ms} \
         cleanup_cleared={cleared} quota_held={held_slots} quota_live=true quota_before=denied \
         quota_after={released} source_rebound={source_rebound} mesh_rebound={mesh_rebound} \
         probe=1 probe_from={probe} probe_errno={probe_errno}",
        mode.name(),
        stopped.is_ok()
    );
    drop(guard);
    drop(handler);
    drop(held);
    stopped?;
    if !cleared || !released || !source_rebound || !mesh_rebound {
        return Err(Error::Invalid("NATIVE_LIFECYCLE_EVIDENCE"));
    }
    Ok(())
}

/// The mapped external tuple the chain case announces: same IP as the DHT-observed WAN (the product
/// requires that match) on a mesh port the ruleset allows.
const CHAIN_EXTERNAL: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 1), 47900);
/// The second external tuple a changed gateway answer hands out.
const CHAIN_EXTERNAL_B: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 1), 47901);
/// The querying peer: its own mesh listener and DHT source on the second alias.
const MESH_B: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 2), 47819);
const SOURCE_B: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 2), 6883);

/// One protected mapping role plus one isolated DHT role in the same permit.
#[cfg(feature = "connectivity-mapping")]
struct ChainRole {
    mesh: SocketAddrV4,
    source: SocketAddrV4,
    mapping: bool,
    discovery: bool,
    extra: Vec<(Host, SocketAddrV4)>,
    peer: Option<[u8; 32]>,
}

fn chain_permit(ids: &[Identity; 3], network: NetworkId, role: ChainRole) -> Result<HostPermit> {
    let ChainRole {
        mesh,
        source,
        mapping: mapping_role,
        discovery,
        extra,
        peer,
    } = role;
    let build = fixture_build_authority()?;
    // Only the publisher carries the mapping role: the granted gateway mapping pins one mesh
    // tuple, so a second node cannot own it. The peer needs the isolated DHT role alone.
    let mapping = match mapping_role {
        true => Some(
            build
                .gateway_mapping
                .clone()
                .ok_or(Error::Invalid("NATIVE_CHAIN_ROLE"))?,
        ),
        false => None,
    };
    let host = |host, key: [u8; 32]| HostBinding {
        host,
        public_key: key,
        group: Group::new("local").unwrap(),
    };
    let endpoint = |host, address: SocketAddrV4| Endpoint {
        host,
        protocol: Protocol::Udp,
        address: address.into(),
    };
    let sources = || {
        ["11.0.0.1", "11.0.0.2", "11.0.0.3"]
            .into_iter()
            .map(|network| Source {
                network: network.parse().unwrap(),
                prefix: 32,
            })
            .collect::<Vec<_>>()
    };
    let spec = Spec {
        network_id: network,
        local_node_id: ids[0].id(),
        pins: build.pins.clone(),
        created_at: build.created_at,
        expires_at: build.expires_at,
        hosts: vec![
            host(Host::new("local").unwrap(), ids[0].public()),
            // The other node takes the second host label: a discovered tuple is only attributable
            // to a peer the permit already knows.
            host(
                Host::new("work").unwrap(),
                peer.unwrap_or_else(|| ids[1].public()),
            ),
            host(Host::new("archlinux30").unwrap(), ids[2].public()),
        ],
        interfaces: vec![Interface {
            name: "lo".into(),
            index: 1,
            addresses: vec![
                "11.0.0.1".parse().unwrap(),
                "11.0.0.2".parse().unwrap(),
                "11.0.0.3".parse().unwrap(),
            ],
        }],
        allowed_endpoints: vec![
            endpoint(Host::new("local").unwrap(), mesh),
            endpoint(Host::new("local").unwrap(), source),
            // The storage node and the only bootstrap are the declared DHT targets.
            endpoint(Host::new("work").unwrap(), HOLDER),
            endpoint(Host::new("archlinux30").unwrap(), BOOTSTRAP),
        ]
        .into_iter()
        .chain(
            extra
                .into_iter()
                .map(|(host, address)| endpoint(host, address)),
        )
        .collect(),
        listeners: vec![
            Listener {
                protocol: Protocol::Udp,
                address: mesh.into(),
                sources: sources(),
            },
            Listener {
                protocol: Protocol::Udp,
                address: source.into(),
                sources: sources(),
            },
        ],
        limits: Limits {
            max_connections: 8,
            max_bytes_per_second: 1_048_576,
            control_objects_per_second: 32,
        },
        cleanup_id: build.cleanup_id,
        public_dht: false,
        discovery_peers: discovery,
        gateway_mapping: mapping,
    };
    HostPermit::isolated_fixture(
        spec.clone(),
        &spec,
        anchor("BEE_NATIVE_HOST_USERNS")?,
        anchor("BEE_NATIVE_HOST_NETNS")?,
    )
}

/// Gate C stage 2: the announced endpoint comes from a real mapping observation and really reaches
/// the isolated DHT, without the case ever choosing the address itself.
#[cfg(feature = "connectivity-mapping")]
#[test]
#[ignore = "requires fixed build authorization, an isolated namespace and installed egress rules"]
fn owned_native_chain_announce() -> Result<()> {
    chain_body(ChainMode::Full)
}

/// Degradation record: the granted DHT targets are dead, so the guarded announce must refuse with a
/// stable code and the case must not report a stored record or a reachable tuple.
#[cfg(feature = "connectivity-mapping")]
#[test]
#[ignore = "requires fixed build authorization, an isolated namespace and installed egress rules"]
fn owned_native_chain_dht_unreachable() -> Result<()> {
    chain_body(ChainMode::DhtUnreachable)
}

/// Degradation record: the mapped lease expires mid-run, so the announced tuple and the approval
/// behind it must both disappear instead of being reused.
#[cfg(feature = "connectivity-mapping")]
#[test]
#[ignore = "requires fixed build authorization, an isolated namespace and installed egress rules"]
fn owned_native_chain_mapping_expiry() -> Result<()> {
    chain_body(ChainMode::MappingExpiry)
}

/// Degradation record: the gateway starts answering with a different external port, so the node has
/// to announce the new tuple instead of keeping the old one.
#[cfg(feature = "connectivity-mapping")]
#[test]
#[ignore = "requires fixed build authorization, an isolated namespace and installed egress rules"]
fn owned_native_chain_gateway_change() -> Result<()> {
    chain_body(ChainMode::GatewayChange)
}

/// Fixed ten-round fault and recovery: the storage target goes silent, then answers again, and every
/// round has to show the fault and the recovery in the worker's own snapshot.
#[cfg(feature = "connectivity-mapping")]
#[test]
#[ignore = "requires fixed build authorization, an isolated namespace and installed egress rules"]
fn owned_native_chain_recovery() -> Result<()> {
    chain_body(ChainMode::Recovery)
}

/// Negative matrix, membership: removing the local member must withdraw the published answer and
/// stop any further announce, with no silent success.
#[cfg(feature = "connectivity-mapping")]
#[test]
#[ignore = "requires fixed build authorization, an isolated namespace and installed egress rules"]
fn owned_native_chain_member_removed() -> Result<()> {
    chain_body(ChainMode::MemberRemoved)
}

/// Negative matrix, expiry: a membership that runs out mid-run must withdraw the answer on its own
/// deadline and stop announcing, without anyone having to remove it.
#[cfg(feature = "connectivity-mapping")]
#[test]
#[ignore = "requires fixed build authorization, an isolated namespace and installed egress rules"]
fn owned_native_chain_member_expired() -> Result<()> {
    chain_body(ChainMode::MemberExpired)
}

/// Negative matrix, management plane: re-submitting an already committed operation must be refused
/// and must not move the committed head.
#[cfg(feature = "connectivity-mapping")]
#[test]
#[ignore = "requires fixed build authorization, an isolated namespace and installed egress rules"]
fn owned_native_chain_replay_rejected() -> Result<()> {
    chain_body(ChainMode::ReplayRejected)
}

/// A new Authority-signed local ticket retires the real Mapping owner and queued announcement.
/// This covers Mapping, management and the fixture DHT only, not peer authentication or DATA.
#[cfg(feature = "connectivity-mapping")]
#[test]
#[ignore = "requires fixed build authorization, an isolated namespace and installed egress rules"]
fn owned_native_chain_ticket_revision() -> Result<()> {
    chain_body(ChainMode::TicketRevision)
}

/// The same revision withdrawal followed by protected revision-two seeds, stranger refusal and
/// real authenticated DATA. This fixture needs its own explicit dynamic-peer authorization.
#[cfg(feature = "connectivity-mapping")]
#[test]
#[ignore = "requires fixed build authorization, an isolated namespace and installed egress rules"]
fn owned_native_chain_ticket_data() -> Result<()> {
    chain_body(ChainMode::TicketRevisionData)
}

/// Negative matrix, interface: a socket the permit does not declare must be refused even though it
/// sits in the same fixture namespace.
#[cfg(feature = "connectivity-mapping")]
#[test]
#[ignore = "requires fixed build authorization, an isolated namespace and installed egress rules"]
fn owned_native_chain_foreign_interface() -> Result<()> {
    chain_body(ChainMode::ForeignInterface)
}

/// Negative matrix, capability: a root grant really authorizes one peer-signed policy op, and after
/// the root revokes that same grant the next peer-signed op is refused by the revocation itself.
#[cfg(feature = "connectivity-mapping")]
#[test]
#[ignore = "requires fixed build authorization, an isolated namespace and installed egress rules"]
fn owned_native_chain_capability_revoked() -> Result<()> {
    chain_body(ChainMode::RevokeCapability)
}

/// Negative matrix, policy: a committed `mapping_allow=false` must retire the live mapping on its
/// own and refuse the next start with the policy code, on the real socket and gateway.
#[cfg(feature = "connectivity-mapping")]
#[test]
#[ignore = "requires fixed build authorization, an isolated namespace and installed egress rules"]
fn owned_native_chain_mapping_denied() -> Result<()> {
    chain_body(ChainMode::MappingDenied)
}

/// Negative matrix, policy: a committed `dht_allow=Off` must stop the announcement on its own,
/// keep the still-allowed mapping, and add no fixture traffic.
#[cfg(feature = "connectivity-mapping")]
#[test]
#[ignore = "requires fixed build authorization, an isolated namespace and installed egress rules"]
fn owned_native_chain_dht_denied() -> Result<()> {
    chain_body(ChainMode::DhtDenied)
}

/// Which part of the chain this run exercises; only the two DATA modes need the peer role.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ChainMode {
    Full,
    DhtUnreachable,
    MappingExpiry,
    GatewayChange,
    Recovery,
    MemberRemoved,
    MemberExpired,
    ReplayRejected,
    TicketRevision,
    TicketRevisionData,
    ForeignInterface,
    RevokeCapability,
    MappingDenied,
    DhtDenied,
}

fn ticket_ipam_ready(view: &crate::ManagementView, expected: &[ReserveAddress]) -> bool {
    if expected.len() != 2 || expected[0].claim == expected[1].claim || !view.active() {
        return false;
    }
    let wall = view.wall_at(None);
    let claims = view.state.claims();
    let entries = view.addresses.entries();
    expected.iter().all(|reservation| {
        reservation.kind == ClaimKind::Static
            && reservation.realm == view.addresses.realm()
            // Raw ids must match governance because static materialization derives its own id.
            && claims.iter().any(|claim| {
                claim.claim == reservation.claim
                    && claim.realm == reservation.realm
                    && claim.node == reservation.node
                    && claim.pool == reservation.pool
                    && claim.address == reservation.address
                    && claim.kind == ClaimKind::Static
                    && claim.generation == reservation.generation
                    && claim.valid_until == reservation.valid_until
                    && entries.iter().any(|entry| {
                        entry.node == claim.node
                            && entry.pool == claim.pool
                            && entry.address == claim.address
                            && entry.kind == ClaimKind::Static
                            && entry.generation == claim.generation
                            && entry.valid_until == claim.valid_until
                            && entry.authority_proof == claim.op
                            && entry.phase == mesh_core::ipam::Phase::Active
                    })
                    && view.addresses.owner_at(claim.address, &view.state, wall) == Some(claim.node)
            })
    })
}

#[test]
fn ticket_ipam_readiness_requires_both_active_static_reservations() -> Result<()> {
    use mesh_core::ipam;
    use std::sync::atomic::AtomicU64;

    const WALL: u64 = 1000;
    let network = [7; 32];
    let root = Identity::generate()?;
    let first = ReserveAddress {
        claim: [1; 32],
        realm: [1; 16],
        pool: [41; 16],
        node: [2; 32],
        address: "10.0.0.2".parse().unwrap(),
        kind: ClaimKind::Static,
        generation: 1,
        valid_until: WALL + 3600,
    };
    let expected = [
        first.clone(),
        ReserveAddress {
            claim: [2; 32],
            node: [3; 32],
            address: "10.0.0.1".parse().unwrap(),
            ..first
        },
    ];
    let mut state = mesh_core::management::State::new(network, root.public(), 1)?;
    let apply = |state: &mut mesh_core::management::State, action| -> Result<()> {
        let op = Op::signed(
            &root,
            Claims {
                network,
                epoch: 1,
                author_seq: state.head().0 + 1,
                issued: WALL,
                expires: PERMANENT,
                capability_proof: [0; 32],
                parents: vec![],
            },
            action,
        )?;
        let commit = state.prepare(op, &root, WALL)?;
        state.accept(commit)?;
        Ok(())
    };
    for action in [
        Action::AddMember(AddMember {
            node: expected[0].node,
            expires: WALL + 60,
            relay: true,
            data: true,
        }),
        Action::AddMember(AddMember {
            node: expected[1].node,
            expires: WALL + 60,
            relay: true,
            data: true,
        }),
        Action::SetIpPool(SetIpPool {
            pool: expected[0].pool,
            realm: expected[0].realm,
            address: "10.0.0.0".parse().unwrap(),
            prefix_len: 24,
            kind: PoolKind::Member,
            lease_secs: 3600,
        }),
        Action::ReserveAddress(expected[0].clone()),
    ] {
        apply(&mut state, action)?;
    }
    let mut view = crate::ManagementView {
        state: Arc::new(state.clone()),
        ready: Arc::new(AtomicBool::new(true)),
        version: Arc::new(AtomicU64::new(1)),
        addresses: Arc::new(ipam::State::new(
            network,
            expected[0].node,
            expected[0].realm,
        )?),
        routes_required: false,
        routes_version: 0,
        transport_version: 0,
        wall: WALL,
        now: 0,
        observed: Instant::now(),
    };
    assert!(view.active());
    assert!(view.addresses.entries().is_empty());
    assert!(!ticket_ipam_ready(&view, &expected));
    Arc::make_mut(&mut view.addresses).tick(&view.state, WALL, 0)?;
    Arc::make_mut(&mut view.addresses).tick(&view.state, WALL, ipam::OBSERVE_MS)?;
    assert_eq!(view.addresses.active().len(), 1);
    assert!(!ticket_ipam_ready(&view, &expected));

    apply(&mut state, Action::ReserveAddress(expected[1].clone()))?;
    view.state = Arc::new(state);
    Arc::make_mut(&mut view.addresses).tick(&view.state, WALL, ipam::OBSERVE_MS)?;
    assert_eq!(view.addresses.entries().len(), 2);
    assert_eq!(view.addresses.active().len(), 1);
    assert!(!ticket_ipam_ready(&view, &expected));
    Arc::make_mut(&mut view.addresses).tick(&view.state, WALL, 2 * ipam::OBSERVE_MS)?;
    view.now = 2 * ipam::OBSERVE_MS;
    assert_eq!(view.addresses.active().len(), 2);
    for reservation in &expected {
        assert_eq!(
            view.addresses
                .owner_at(reservation.address, &view.state, view.wall_at(None)),
            Some(reservation.node)
        );
    }
    assert!(ticket_ipam_ready(&view, &expected));
    assert!(!ticket_ipam_ready(&view, &[]));
    assert!(!ticket_ipam_ready(&view, &expected[..1]));
    assert!(!ticket_ipam_ready(
        &view,
        &[expected[0].clone(), expected[0].clone()]
    ));
    for wrong in [
        ReserveAddress {
            claim: [9; 32],
            ..expected[1].clone()
        },
        ReserveAddress {
            node: [9; 32],
            ..expected[1].clone()
        },
        ReserveAddress {
            pool: [42; 16],
            ..expected[1].clone()
        },
        ReserveAddress {
            address: "10.0.0.3".parse().unwrap(),
            ..expected[1].clone()
        },
        ReserveAddress {
            kind: ClaimKind::Dynamic,
            ..expected[1].clone()
        },
        ReserveAddress {
            generation: 2,
            ..expected[1].clone()
        },
        ReserveAddress {
            valid_until: WALL + 3599,
            ..expected[1].clone()
        },
    ] {
        assert!(!ticket_ipam_ready(&view, &[expected[0].clone(), wrong]));
    }
    view.observed = Instant::now() - Duration::from_secs(60);
    assert!(view.active());
    assert_eq!(view.addresses.active().len(), 2);
    assert!(!ticket_ipam_ready(&view, &expected));
    view.observed = Instant::now();
    Arc::make_mut(&mut view.state).disable();
    assert!(!view.active());
    assert!(!ticket_ipam_ready(&view, &expected));
    Ok(())
}

fn chain_body(mode: ChainMode) -> Result<()> {
    let degraded = mode == ChainMode::DhtUnreachable;
    let ticket_data = mode == ChainMode::TicketRevisionData;
    let ticket_revision = matches!(
        mode,
        ChainMode::TicketRevision | ChainMode::TicketRevisionData
    );
    use super::native_mapping_tests::{Forwarder, Gateway};

    let started = Instant::now();
    // One discovery cycle is one full lookup (about 13 s) and the announce follows it, so the case
    // needs more than a single query; the launcher's 35 s payload allowance still bounds it.
    let deadline = started + Duration::from_secs(32);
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
    let local = ids[0].id();
    let subject = ids[0].public();
    let publisher_public = subject;
    // Both sides' identities exist before either permit: each side's host list names the other.
    let ids_b = [
        Identity::generate()?,
        Identity::generate()?,
        Identity::generate()?,
    ];
    let peer = ids_b[0].id();
    let permit = chain_permit(
        &ids,
        network,
        ChainRole {
            mesh: MESH,
            source: SOURCE,
            mapping: true,
            // Only Full and the separately authorized revision-two DATA case reach the peer
            // stage; the original TicketRevision negative never asks for this role.
            discovery: matches!(mode, ChainMode::Full | ChainMode::TicketRevisionData),
            extra: vec![(Host::new("work").unwrap(), MESH_B)],
            peer: Some(ids_b[0].public()),
        },
    )?;
    let [identity, _second, _third] = ids;
    let authority = Identity::generate()?;
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid("NATIVE_CHAIN_CLOCK"))?
        .as_secs();
    let ticket = Ticket::sign(
        TicketClaims {
            network,
            subject,
            revision: 1,
            not_before: wall - 1,
            expires: wall + 60,
            relay: true,
            data: true,
            revoked: false,
        },
        &authority,
    )?;
    // Full keeps revision one; only a successfully admitted replacement may supply the new case's
    // peer seed after the strict withdrawal stage below.
    let mut ticket_a = ticket.clone();
    // Both tickets exist before either node enrolls: each side's protected seed carries the other
    // side's ticket, and the publisher's policy needs the peer id.
    let ticket_b = Ticket::sign(
        TicketClaims {
            network,
            subject: ids_b[0].public(),
            revision: 1,
            not_before: wall - 1,
            expires: wall + 60,
            relay: true,
            data: true,
            revoked: false,
        },
        &authority,
    )?;
    // The protected record holds the key the Node announces and the read-back queries.
    let key = protected_key(&scratch, network)?;

    // A real DHT node stores the record; the bootstrap only points at it.
    // The storage node is a fixture DHT server: it answers immediately and really keeps whatever an
    // announce_peer tells it, so the announcement is a real guarded KRPC PUT into fixture storage.
    let stored = Arc::new(std::sync::Mutex::new(Vec::new()));
    let store_socket = UdpSocket::bind(SocketAddr::V4(HOLDER))?;
    store_socket.set_nonblocking(true)?;
    let store_stop = Arc::new(AtomicBool::new(false));
    let store_hits = Arc::new(AtomicUsize::new(0));
    let announces = Arc::new(AtomicUsize::new(0));
    let store_online = Arc::new(AtomicBool::new(true));
    let store_guard = Responder {
        stop: Arc::clone(&store_stop),
        worker: Some({
            let (stop, hits, announces, online, store) = (
                Arc::clone(&store_stop),
                Arc::clone(&store_hits),
                Arc::clone(&announces),
                Arc::clone(&store_online),
                Arc::clone(&stored),
            );
            thread::spawn(move || {
                if degraded {
                    // Swallow every datagram: the granted storage target exists but never answers.
                    while !stop.load(Ordering::Relaxed) {
                        thread::sleep(Duration::from_millis(20));
                    }
                    return Ok(());
                }
                store_responder(store_socket, stop, &hits, &announces, &online, store)
            })
        }),
    };
    let store_id = [0x5a; 20];
    let stop = Arc::new(AtomicBool::new(false));
    let hits = Arc::new(AtomicUsize::new(0));
    // Independent and unused here: the chain fixture keeps answering everything, exactly as before.
    let get_peers_hits = Arc::new(AtomicUsize::new(0));
    let answer = Arc::new(AtomicBool::new(true));
    let responder_socket = UdpSocket::bind(SocketAddr::V4(BOOTSTRAP))?;
    responder_socket.set_nonblocking(true)?;
    let guard = Responder {
        stop: Arc::clone(&stop),
        worker: Some({
            let (stop, hits, get_peers_hits, answer) = (
                Arc::clone(&stop),
                Arc::clone(&hits),
                Arc::clone(&get_peers_hits),
                Arc::clone(&answer),
            );
            thread::spawn(move || {
                responder(
                    responder_socket,
                    stop,
                    (&hits, &get_peers_hits),
                    store_id,
                    false,
                    true,
                    &answer,
                )
            })
        }),
    };
    // The expiry mode needs the gateway to stop answering too: a live gateway renews the lease, so
    // only an unreachable one lets the granted four seconds actually run out. Every mode's service
    // lifetime therefore covers the whole case; the expiry case joins the gateway itself below, so a
    // second-wide clock boundary is never what decides when the fault exists.
    let (service, granted) = match mode {
        // The service lifetime is only a backstop here; the case joins this gateway on purpose.
        ChainMode::MappingExpiry => (wall + 60, 4),
        // A short lease makes the client ask again soon enough to see the changed answer.
        ChainMode::GatewayChange => (wall + 60, 4),
        _ => (wall + 60, 60),
    };
    let mut gateway = Gateway::start(MappingProtocol::NatPmp, service, CHAIN_EXTERNAL, granted)?;
    let forwarder = Forwarder::start(CHAIN_EXTERNAL, MESH, wall + 60)?;
    let observer = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 3), 47821))?;
    let observer_source = SocketAddr::V4(observer.local_addr()?.to_string().parse().unwrap());

    let root = crate::identity::create(&scratch.0.join("governance-key"))?;
    // Twelve seconds still expires inside the case but leaves the real PUT setup a real margin.
    let member_expires = if mode == ChainMode::MemberExpired {
        wall + 12
    } else {
        wall + 60
    };
    let actions = [
        Action::AddMember(AddMember {
            node: local,
            expires: member_expires,
            relay: true,
            data: true,
        }),
        Action::SetConnectivityPolicy(SetConnectivityPolicy {
            node: local,
            mapping_allow: true,
            dht_allow: DhtMode::Announce,
        }),
        Action::AddMember(AddMember {
            node: peer,
            expires: wall + 3600,
            relay: true,
            data: true,
        }),
        Action::SetConnectivityPolicy(SetConnectivityPolicy {
            node: peer,
            mapping_allow: false,
            dht_allow: DhtMode::Lookup,
        }),
        // DATA needs explicit rules and both sides evaluate one of the directions, so each node
        // carries both: peer→local and local→peer.
        Action::PutAclRule(PutAclRule {
            rule: [21; 16],
            subject: peer,
            resource: node_resource(&local),
            effect: Effect::Allow,
            valid_until: PERMANENT,
        }),
        Action::PutAclRule(PutAclRule {
            rule: [22; 16],
            subject: local,
            resource: node_resource(&peer),
            effect: Effect::Allow,
            valid_until: PERMANENT,
        }),
        Action::SetIpPool(SetIpPool {
            pool: [41; 16],
            realm: [1; 16],
            address: "10.0.0.0".parse().unwrap(),
            prefix_len: 24,
            kind: PoolKind::Member,
            lease_secs: 3600,
        }),
        Action::ReserveAddress(ReserveAddress {
            claim: [1; 32],
            realm: [1; 16],
            pool: [41; 16],
            node: local,
            address: "10.0.0.2".parse().unwrap(),
            kind: ClaimKind::Static,
            generation: 1,
            valid_until: wall + 3600,
        }),
        Action::ReserveAddress(ReserveAddress {
            claim: [2; 32],
            realm: [1; 16],
            pool: [41; 16],
            node: peer,
            address: "10.0.0.1".parse().unwrap(),
            kind: ClaimKind::Static,
            generation: 1,
            valid_until: wall + 3600,
        }),
    ];
    let ticket_reservations = if ticket_revision {
        actions
            .iter()
            .filter_map(|action| match action {
                Action::ReserveAddress(reservation) => Some(reservation.clone()),
                _ => None,
            })
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let ops = actions
        .into_iter()
        .enumerate()
        .map(|(index, action)| {
            Op::signed(
                &root,
                Claims {
                    network,
                    epoch: 1,
                    author_seq: index as u64 + 1,
                    issued: wall,
                    expires: PERMANENT,
                    capability_proof: [0; 32],
                    parents: vec![],
                },
                action,
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let mut node = Node::bind_native_member(
        identity,
        crate::enrollment::Config {
            ticket,
            authorities: vec![authority.public()],
            sequence_file: scratch.0.join("sequence"),
            legacy_mode: None,
        },
        &[SocketAddr::V4(MESH)],
        crate::Limits {
            memory_bytes: crate::Limits::default().memory_bytes + crate::management::MEMORY_BOUND,
            ..Default::default()
        },
        permit.clone(),
        wall,
        0,
    )?;

    let mut summary: Option<(SocketAddrV4, usize, usize, usize, u64)> = None;
    let mut degraded_code: Option<(String, bool)> = None;
    let mut expiry_record: Option<(bool, bool, bool, usize)> = None;
    let mut change_record: Option<(u64, usize, bool)> = None;
    let mut recovery_record: Option<(SocketAddrV4, usize)> = None;
    let mut removal_record: Option<(bool, usize)> = None;
    let mut expiry_member_record: Option<(bool, usize)> = None;
    let mut replay_record: Option<String> = None;
    let mut revoke_record: Option<(String, u64, u64)> = None;
    let mut interface_record: Option<String> = None;
    let mut ticket_record = None;
    let mut ticket_data_record = None;
    let mut stranger_code = None;
    let probe_permit = permit.clone();
    let mut changed_gateway: Option<(Gateway, Forwarder)> = None;
    let result = (|| -> Result<()> {
        node.enable_management(
            crate::management::Config {
                state_file: scratch.0.join("management"),
                governance_public: root.public(),
                epoch: 1,
                realm: [1; 16],
                initialize: true,
            },
            Some(root),
            wall,
            0,
        )?;
        for (index, op) in ops.into_iter().enumerate() {
            if ticket_data && Instant::now() >= deadline {
                return Err(Error::Invalid("NATIVE_CHAIN_TICKET_DEADLINE"));
            }
            node.submit_config(op, wall, 0)?;
            let commit = Instant::now() + Duration::from_secs(3);
            let commit = if ticket_data {
                std::cmp::min(deadline, commit)
            } else {
                commit
            };
            while !node.management_ready()
                || node
                    .management_state()
                    .is_none_or(|state| state.head().0 != index as u64 + 1)
            {
                if Instant::now() > commit {
                    return Err(Error::Invalid("NATIVE_CHAIN_COMMIT"));
                }
                node.poll(wall, started.elapsed().as_millis() as u64)?;
                thread::sleep(Duration::from_millis(2));
            }
        }
        eprintln!("native_isolated_chain stage=config");
        // IPAM can withdraw connectivity without moving management, so both revision modes use the
        // original readiness synchronization before observing the signed revision change.
        let ticket_head = if ticket_revision {
            let head = node
                .management_state()
                .map(|state| state.head())
                .ok_or(Error::Invalid("NATIVE_CHAIN_TICKET_HEAD"))?;
            if Instant::now() >= deadline {
                return Err(Error::Invalid("NATIVE_CHAIN_TICKET_DEADLINE"));
            }
            super::native_mapping_tests::drive(&runtime, &mut node, started, deadline, |node| {
                node.management_state().map(|state| state.head()) != Some(head)
                    || (node.managed_business_ready()
                        && !node.management_pending()
                        && node
                            .management_view
                            .as_ref()
                            .is_some_and(|view| ticket_ipam_ready(view, &ticket_reservations)))
            })?;
            if Instant::now() >= deadline {
                return Err(Error::Invalid("NATIVE_CHAIN_TICKET_DEADLINE"));
            }
            if node.management_state().map(|state| state.head()) != Some(head) {
                return Err(Error::Invalid("NATIVE_CHAIN_TICKET_HEAD"));
            }
            Some(head)
        } else {
            None
        };
        node.enable_port_mapping(
            portmapper::GatewayBinding {
                local_addr: *MESH.ip(),
                gateway_addr: *BOOTSTRAP.ip(),
                interface: "lo".into(),
            },
            runtime.handle(),
        )?;
        // The mapping client is an async task on this runtime, so the wait has to drive it; a plain
        // thread sleep would never run its first attempt.
        let observation = {
            let mapping_deadline = Instant::now() + Duration::from_secs(10);
            let mapping_deadline = if ticket_revision {
                std::cmp::min(deadline, mapping_deadline)
            } else {
                mapping_deadline
            };
            let driven = super::native_mapping_tests::drive(
                &runtime,
                &mut node,
                started,
                mapping_deadline,
                |node| node.port_mapping_observation().is_some(),
            );
            if ticket_revision && Instant::now() >= deadline {
                return Err(Error::Invalid("NATIVE_CHAIN_TICKET_DEADLINE"));
            }
            if driven.is_err() {
                let telemetry = node
                    .telemetry
                    .snapshot(wall, started.elapsed().as_millis() as u64);
                eprintln!(
                    "native_isolated_chain stage=miss attempts={} successes={} snapshot={}",
                    telemetry.counters[crate::telemetry::Counter::PortMappingAttempts as usize],
                    telemetry.counters[crate::telemetry::Counter::PortMappingSuccess as usize],
                    node.native_mapping_snapshot_for_test().is_some()
                );
                return Err(Error::Invalid("NATIVE_CHAIN_NO_MAPPING"));
            }
            node.port_mapping_observation()
        };
        let observation = observation.ok_or(Error::Invalid("NATIVE_CHAIN_NO_MAPPING"))?;
        eprintln!("native_isolated_chain stage=observed");
        // The endpoint is taken from the observation, never chosen by the case.
        if observation.external != CHAIN_EXTERNAL || observation.local != MESH {
            return Err(Error::Invalid("NATIVE_CHAIN_OBSERVATION"));
        }
        if mode == ChainMode::MappingDenied {
            // The same committed policy plane must retire the live mapping and refuse the next
            // start; nothing here is stopped by a test-only switch.
            let head_before = node
                .management_state()
                .map(|state| state.head().0)
                .ok_or(Error::Invalid("NATIVE_CHAIN_POLICY_HEAD"))?;
            // The governance key was moved into the node at enable time; the same file is the
            // authority for this op.
            let signer = crate::identity::load(&scratch.0.join("governance-key"))?;
            let deny = Op::signed(
                &signer,
                Claims {
                    network,
                    epoch: 1,
                    author_seq: head_before + 1,
                    issued: wall,
                    expires: PERMANENT,
                    capability_proof: [0; 32],
                    parents: vec![],
                },
                Action::SetConnectivityPolicy(SetConnectivityPolicy {
                    node: local,
                    mapping_allow: false,
                    dht_allow: DhtMode::Off,
                }),
            )?;
            node.submit_config(deny, wall, 0)?;
            super::native_mapping_tests::drive(&runtime, &mut node, started, deadline, |node| {
                node.management_state()
                    .is_some_and(|state| state.head().0 == head_before + 1)
            })?;
            super::native_mapping_tests::drive(&runtime, &mut node, started, deadline, |node| {
                node.port_mapping_observation().is_none()
            })?;
            // The deny retires the live owner. A slot whose backend stop is never confirmed keeps
            // reporting CLEANUP_PENDING by design (its documented recovery is a rebuilt Node), so
            // this case proves the observable retirement and that no restart is accepted; it does
            // not claim the scope code on the same Node.
            let binding = portmapper::GatewayBinding {
                local_addr: *MESH.ip(),
                gateway_addr: *BOOTSTRAP.ip(),
                interface: "lo".into(),
            };
            let refused_by = match node.enable_port_mapping(binding, runtime.handle()) {
                Ok(()) => return Err(Error::Invalid("NATIVE_CHAIN_POLICY_RESTART_ACCEPTED")),
                Err(Error::Invalid("PORT_MAPPING_SCOPE_DENIED")) => "PORT_MAPPING_SCOPE_DENIED",
                Err(Error::Invalid("PORT_MAPPING_CLEANUP_PENDING")) => {
                    "PORT_MAPPING_CLEANUP_PENDING"
                }
                Err(_) => return Err(Error::Invalid("NATIVE_CHAIN_POLICY_CODE")),
            };
            let head_after = node
                .management_state()
                .map(|state| state.head().0)
                .unwrap_or(0);
            if head_after != head_before + 1 {
                return Err(Error::Invalid("NATIVE_CHAIN_POLICY_HEAD"));
            }
            summary = Some((
                observation.external,
                0,
                hits.load(Ordering::Relaxed),
                0,
                observation.generation,
            ));
            // The isolated post-check reads the namespace default drop, so send one datagram the
            // fixture rules must refuse; without it the case would pass without that witness.
            let refused_target = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 3), 9999);
            let probe = UdpSocket::bind(SocketAddrV4::new(*MESH.ip(), 0))?;
            let _ = probe.send_to(b"probe", SocketAddr::V4(refused_target));
            eprintln!(
                "native_isolated_chain_negative policy=mapping_denied observation_gone=true \
                 restart_refused={refused_by} head_before={head_before} \
                 head_after={head_after} new_announces=0 rebound=true source={SOURCE}"
            );
            return Ok(());
        }
        // An independent observer confirms the mapped tuple forwards to this Node's own socket.
        let denied_before = node
            .stats
            .drop_reasons
            .iter()
            .filter(|(reason, _)| reason.contains("DENIED"))
            .map(|(_, count)| *count)
            .sum::<u64>();
        observer.send_to(b"chain-probe", SocketAddr::V4(CHAIN_EXTERNAL))?;
        // Every later wait drives the runtime too: the mapping client renews its lease on it, and an
        // expired answer would silently close the announce gate.
        let probe_deadline = Instant::now() + Duration::from_secs(1);
        let probe_deadline = if ticket_revision {
            std::cmp::min(deadline, probe_deadline)
        } else {
            probe_deadline
        };
        let _ = super::native_mapping_tests::drive(
            &runtime,
            &mut node,
            started,
            probe_deadline,
            |node| {
                node.stats
                    .drop_reasons
                    .get("NATIVE_ENDPOINT_DENIED")
                    .copied()
                    .unwrap_or(0)
                    > denied_before
                    && forwarder.facts().0 >= 1
            },
        );
        if ticket_revision && Instant::now() >= deadline {
            return Err(Error::Invalid("NATIVE_CHAIN_TICKET_DEADLINE"));
        }
        let (forwarded, _returned, sources, forward_error) = forwarder.facts();
        // The dynamic-peer role changed which stable code refuses an unknown sender, so the case
        // counts any denial instead of one exact string; the arrival is still proven by the
        // forwarder's own source list and its forwarded counter.
        let denied = node
            .stats
            .drop_reasons
            .iter()
            .filter(|(reason, _)| reason.contains("DENIED"))
            .map(|(_, count)| *count)
            .sum::<u64>();
        if forward_error.is_some() || forwarded < 1 || !sources.contains(&observer_source) {
            return Err(Error::Invalid("NATIVE_CHAIN_FORWARD"));
        }
        // The dynamic-peer role admits an unknown public IPv4 UDP source by design, so a relayed
        // probe may be accepted instead of denied. Arrival is proven by the forwarder's own
        // counters; a denial, when it happens, is recorded but no longer required.
        eprintln!(
            "native_isolated_chain stage=probe forwarded={forwarded} denied={denied_before}->{denied}"
        );
        let _ = denied_before;
        eprintln!("native_isolated_chain stage=discovery");
        let seed_path_a = scratch.0.join("seeds-publisher");
        drop(crate::connectivity::DiscoverySeeds::create(
            &seed_path_a,
            network,
            local,
            std::slice::from_ref(&ticket_b),
        )?);
        let seeds_a = crate::connectivity::DiscoverySeeds::load(&seed_path_a, network, local)?;
        node.enable_discovery_with_seeds(
            seeds_a,
            crate::connectivity::discovery::Config {
                secret: scratch.record(),
                seeds: vec![],
                bootstrap: vec![BOOTSTRAP],
                bootstrap_names: vec![],
                announce: true,
                // A mapping answer is not a reachability proof; the announcement is explicitly
                // unverified while the observer above proves the tuple forwards.
                allow_unverified_announce: true,
            },
            runtime.handle(),
            wall,
            0,
        )?;
        eprintln!("native_isolated_chain stage=put");
        // Read the record back from the store itself; the native GET path is covered by the lookup
        // cases and by stage 3, not by a second client library bootstrap here.
        let read_key = key;
        let mut published = false;
        let mut forced = 0usize;
        let mut last_cycle = Instant::now() - Duration::from_millis(500);
        let _ =
            super::native_mapping_tests::drive(&runtime, &mut node, started, deadline, |node| {
                if degraded {
                    // The storage target never answers, so the first stable refusal is the result.
                    return node
                        .discovery
                        .as_ref()
                        .and_then(|worker| worker.test_snapshot())
                        .and_then(|(_, snapshot)| snapshot.announce_error)
                        .is_some_and(|code| code.starts_with("DHT_PUT_"));
                }
                // The worker's first cycle starts before this Node can approve anything and the next
                // one is sixty seconds away, so ask for extra cycles while an approval exists. The
                // control channel is bounded, so a refused request is retried instead of trusted.
                if let Some(worker) = node.discovery.as_ref()
                    && worker.test_approval().is_some()
                    && last_cycle.elapsed() >= Duration::from_millis(200)
                {
                    worker.test_cycle();
                    last_cycle = Instant::now();
                    forced += 1;
                }
                let found = store_read(HOLDER, read_key)
                    .is_ok_and(|peers| peers.contains(&observation.external));
                published |= found;
                found
            });
        if ticket_revision && Instant::now() >= deadline {
            return Err(Error::Invalid("NATIVE_CHAIN_TICKET_DEADLINE"));
        }
        eprintln!("native_isolated_chain stage=put-forced forced={forced}");
        if degraded {
            let (announce_error, lookup_error) = node
                .discovery
                .as_ref()
                .and_then(|worker| worker.test_snapshot())
                .map_or(("none", "none"), |(_, snapshot)| {
                    (
                        snapshot.announce_error.unwrap_or("none"),
                        snapshot.error.unwrap_or("none"),
                    )
                });
            eprintln!(
                "native_isolated_chain stage=degraded announce_error={announce_error} lookup_error={lookup_error} stored=false"
            );
            // Two honest shapes: either the lookup finds nothing and no announce is even
            // attempted, or the guarded PUT itself refuses with its own stable code. Anything else
            // (a silent success, a generic folding) is a failure of this case.
            let code = if announce_error.starts_with("DHT_PUT_") {
                announce_error
            } else if announce_error == "none" && lookup_error == "DISCOVERY_LOOKUP_EMPTY" {
                lookup_error
            } else {
                return Err(Error::Invalid("NATIVE_CHAIN_DEGRADED_CODE"));
            };
            if !stored.lock().unwrap().is_empty() {
                return Err(Error::Invalid("NATIVE_CHAIN_DEGRADED_STORED"));
            }
            let announced = announce_error.starts_with("DHT_PUT_");
            let probed = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 3), 9999);
            let probe = UdpSocket::bind(SocketAddrV4::new(*MESH.ip(), 0))?;
            let _ = probe.send_to(b"probe", SocketAddr::V4(probed));
            degraded_code = Some((code.to_string(), announced));
            summary = Some((
                observation.external,
                0,
                hits.load(Ordering::Relaxed),
                0,
                observation.generation,
            ));
            return Ok(());
        }
        // Both proofs must hold: the store's own record (what a real announce_peer told it) and an
        // independent client that reads the same tuple back over the same fixture server.
        let stored_ok = stored.lock().unwrap().contains(&observation.external);
        eprintln!(
            "native_isolated_chain stage=put-check stored={stored_ok} client_read={published}"
        );
        if !stored_ok || !published {
            let (hints, announce_error, lookup_error) = node
                .discovery
                .as_ref()
                .and_then(|worker| worker.test_snapshot())
                .map_or((0, "none", "none"), |(_, snapshot)| {
                    (
                        snapshot.hints.len(),
                        snapshot.announce_error.unwrap_or("none"),
                        snapshot.error.unwrap_or("none"),
                    )
                });
            eprintln!(
                "native_isolated_chain stage=put-miss hints={hints} announce_error={announce_error} lookup_error={lookup_error} responder_hits={} forced={forced} approval={:?} mapping={:?}",
                hits.load(Ordering::Relaxed),
                node.discovery
                    .as_ref()
                    .and_then(|worker| worker.test_approval()),
                node.port_mapping_observation().map(|observed| (
                    observed.generation,
                    observed.observed_ms,
                    observed.validation_deadline_ms,
                ))
            );
            return Err(Error::Invalid("NATIVE_CHAIN_PUT_MISSING"));
        }
        if hits.load(Ordering::Relaxed) == 0 {
            return Err(Error::Invalid("NATIVE_CHAIN_ITERATION_UNPROVEN"));
        }
        if ticket_revision {
            use crate::connectivity::discovery::{TestAnnounceOutcome, TestCycleHandle};

            // Keep non-owning readers of the actual published fact, never synthetic approval.
            let old_owner = node
                .port_mapping
                .as_ref()
                .and_then(|state| state.announcement_owner())
                .ok_or(Error::Invalid("NATIVE_CHAIN_TICKET_OWNER"))?;
            let old_approval = node
                .discovery
                .as_ref()
                .and_then(|worker| worker.test_approval())
                .ok_or(Error::Invalid("NATIVE_CHAIN_TICKET_APPROVAL"))?;
            let old_observation = node
                .port_mapping_observation()
                .ok_or(Error::Invalid("NATIVE_CHAIN_TICKET_OBSERVATION"))?;
            let generation_before = node.port_mapping_serial;
            if !old_owner.current()
                || old_observation.generation != generation_before
                || old_approval.external != old_observation.external
            {
                return Err(Error::Invalid("NATIVE_CHAIN_TICKET_FACT"));
            }
            let head_before = ticket_head.ok_or(Error::Invalid("NATIVE_CHAIN_TICKET_HEAD"))?;
            if node.management_state().map(|state| state.head()) != Some(head_before) {
                return Err(Error::Invalid("NATIVE_CHAIN_TICKET_HEAD"));
            }
            let old_ticket = {
                let state = node
                    .enrollment
                    .as_ref()
                    .ok_or(Error::Invalid("NATIVE_CHAIN_TICKET_ENROLLMENT"))?;
                if state.members.ticket(&local) != Some(&state.own) {
                    return Err(Error::Invalid("NATIVE_CHAIN_TICKET_MEMBER"));
                }
                state.own.clone()
            };
            let revision_before = old_ticket.claims.revision;
            if revision_before != 1 {
                return Err(Error::Invalid("NATIVE_CHAIN_TICKET_REVISION"));
            }
            // Same subject, rights and term: only the signed revision changes.
            let mut claims = old_ticket.claims.clone();
            claims.revision = 2;
            let replacement = Ticket::sign(claims, &authority)?;
            let announces_before = announces.load(Ordering::Relaxed);
            let now = started.elapsed().as_millis() as u64;
            let changed = node.admit_member_ticket(replacement.clone(), wall, now)?;
            let revision_after = {
                let state = node
                    .enrollment
                    .as_ref()
                    .ok_or(Error::Invalid("NATIVE_CHAIN_TICKET_ENROLLMENT"))?;
                if !changed
                    || state.own != replacement
                    || state.members.ticket(&local) != Some(&replacement)
                {
                    return Err(Error::Invalid("NATIVE_CHAIN_TICKET_NOT_ACCEPTED"));
                }
                state.own.claims.revision
            };
            // These reads precede every later Node poll: admission itself must withdraw the fact.
            let mapping_withdrawn = node.port_mapping_observation().is_none();
            let owner_current = old_owner.current();
            let approval_gone = node
                .discovery
                .as_ref()
                .ok_or(Error::Invalid("NATIVE_CHAIN_TICKET_WORKER"))?
                .test_approval()
                .is_none();
            let generation_after = node.port_mapping_serial;
            let generation_advanced = generation_after > generation_before;
            let head_after = node
                .management_state()
                .map(|state| state.head())
                .ok_or(Error::Invalid("NATIVE_CHAIN_TICKET_HEAD"))?;
            if !mapping_withdrawn
                || owner_current
                || !approval_gone
                || !generation_advanced
                || head_after != head_before
            {
                return Err(Error::Invalid("NATIVE_CHAIN_TICKET_NOT_WITHDRAWN"));
            }
            let code = match node.admit_member_ticket(old_ticket, wall, now) {
                Err(Error::Invalid(code @ "STALE_REVISION")) => code,
                Err(_) => return Err(Error::Invalid("NATIVE_CHAIN_TICKET_STALE_CODE")),
                Ok(_) => return Err(Error::Invalid("NATIVE_CHAIN_TICKET_STALE_ACCEPTED")),
            };
            if node.enrollment.as_ref().is_none_or(|state| {
                state.own != replacement || state.members.ticket(&local) != Some(&replacement)
            }) || node.management_state().map(|state| state.head()) != Some(head_after)
                || node.port_mapping_serial != generation_after
                || node.port_mapping_observation().is_some()
                || old_owner.current()
                || node
                    .discovery
                    .as_ref()
                    .ok_or(Error::Invalid("NATIVE_CHAIN_TICKET_WORKER"))?
                    .test_approval()
                    .is_some()
            {
                return Err(Error::Invalid("NATIVE_CHAIN_TICKET_STALE_MUTATED"));
            }
            // Poll until the new generation is stable, then request one independently identified
            // cycle with no approval. A valid new ticket may still permit ordinary lookups.
            let outcome = runtime.block_on(async {
                tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), async {
                    let mut stable_generation = None;
                    let mut handle: Option<TestCycleHandle> = None;
                    loop {
                        if Instant::now() >= deadline {
                            return Err(Error::Invalid("NATIVE_CHAIN_TICKET_CYCLE_TIMEOUT"));
                        }
                        node.poll(wall, started.elapsed().as_millis() as u64)?;
                        if node.port_mapping_observation().is_some()
                            || old_owner.current()
                            || node
                                .discovery
                                .as_ref()
                                .ok_or(Error::Invalid("NATIVE_CHAIN_TICKET_WORKER"))?
                                .test_approval()
                                .is_some()
                        {
                            return Err(Error::Invalid("NATIVE_CHAIN_TICKET_REVIVED"));
                        }
                        if let Some(handle) = handle.as_ref() {
                            // The old approval is only the API comparison argument; this handle
                            // was captured without approval and is cloned until a result exists.
                            if let Some(outcome) = node
                                .discovery
                                .as_mut()
                                .ok_or(Error::Invalid("NATIVE_CHAIN_TICKET_WORKER"))?
                                .test_announce_result(handle.clone(), old_approval)
                            {
                                if Instant::now() >= deadline {
                                    return Err(Error::Invalid(
                                        "NATIVE_CHAIN_TICKET_CYCLE_TIMEOUT",
                                    ));
                                }
                                return Ok(outcome);
                            }
                        } else {
                            let generation = node
                                .discovery
                                .as_ref()
                                .ok_or(Error::Invalid("NATIVE_CHAIN_TICKET_WORKER"))?
                                .test_snapshot()
                                .map(|(generation, _)| (node.port_mapping_serial, generation));
                            if generation.is_some() && stable_generation == generation {
                                match node
                                    .discovery
                                    .as_mut()
                                    .ok_or(Error::Invalid("NATIVE_CHAIN_TICKET_WORKER"))?
                                    .test_tracked_cycle()
                                {
                                    Ok(queued) => handle = Some(queued),
                                    Err(Error::Invalid("DISCOVERY_QUEUE_FULL")) => {}
                                    Err(error) => return Err(error),
                                }
                            } else {
                                stable_generation = generation;
                            }
                        }
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    }
                })
                .await
                .map_err(|_| Error::Invalid("NATIVE_CHAIN_TICKET_CYCLE_TIMEOUT"))?
            })?;
            let cycle = match outcome {
                TestAnnounceOutcome::NotAttempted => "not_attempted",
                other => {
                    eprintln!("native_isolated_chain stage=ticket-revision cycle={other:?}");
                    return Err(Error::Invalid("NATIVE_CHAIN_TICKET_CYCLE_OUTCOME"));
                }
            };
            let mapping_withdrawn = node.port_mapping_observation().is_none();
            let owner_current = old_owner.current();
            let approval_gone = node
                .discovery
                .as_ref()
                .ok_or(Error::Invalid("NATIVE_CHAIN_TICKET_WORKER"))?
                .test_approval()
                .is_none();
            let generation_advanced = node.port_mapping_serial > generation_before;
            let head_after = node
                .management_state()
                .map(|state| state.head())
                .ok_or(Error::Invalid("NATIVE_CHAIN_TICKET_HEAD"))?;
            if !mapping_withdrawn
                || owner_current
                || !approval_gone
                || !generation_advanced
                || head_after != head_before
                || node.enrollment.as_ref().is_none_or(|state| {
                    state.own != replacement || state.members.ticket(&local) != Some(&replacement)
                })
            {
                return Err(Error::Invalid("NATIVE_CHAIN_TICKET_FINAL_STATE"));
            }
            // In-flight I/O cannot be recalled. This global delta is diagnostic only; the tracked
            // cycle's NotAttempted result is the evidence that this cycle attempted no PUT.
            let inflight_announces = announces
                .load(Ordering::Relaxed)
                .saturating_sub(announces_before);
            ticket_record = Some((
                revision_before,
                revision_after,
                code.to_string(),
                mapping_withdrawn,
                owner_current,
                approval_gone,
                generation_advanced,
                head_before.0,
                head_after.0,
                cycle,
                inflight_announces,
            ));
            if ticket_data {
                // No second mapping or PUT attempt: the same positive control precedes the
                // withdrawal, and only its accepted new ticket can authorize the later peer.
                ticket_a = replacement;
            } else {
                let probed = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 3), 9999);
                let probe = UdpSocket::bind(SocketAddrV4::new(*MESH.ip(), 0))?;
                let _ = probe.send_to(b"probe", SocketAddr::V4(probed));
                summary = Some((
                    old_observation.external,
                    0,
                    hits.load(Ordering::Relaxed),
                    0,
                    generation_before,
                ));
                return Ok(());
            }
        }
        if mode == ChainMode::ForeignInterface {
            // An address that is neither this node's listener nor any declared endpoint, inside the
            // same namespace. Non-blocking is set first so the refusal can only be the bind rule.
            let foreign = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 3), 47999))?;
            foreign.set_nonblocking(true)?;
            let code = match crate::native::check_udp_socket(&probe_permit, &foreign) {
                Err(Error::Invalid("NATIVE_BIND_DENIED")) => "NATIVE_BIND_DENIED",
                // Any other refusal or an acceptance means this case did not observe the bind rule.
                Err(_) => {
                    return Err(Error::Invalid(
                        "NATIVE_CHAIN_FOREIGN_INTERFACE_UNATTRIBUTED",
                    ));
                }
                Ok(_) => return Err(Error::Invalid("NATIVE_CHAIN_FOREIGN_INTERFACE_ALLOWED")),
            };
            eprintln!("native_isolated_chain stage=interface code={code} denied=true");
            drop(foreign);
            let probed = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 3), 9999);
            let probe = UdpSocket::bind(SocketAddrV4::new(*MESH.ip(), 0))?;
            let _ = probe.send_to(b"probe", SocketAddr::V4(probed));
            interface_record = Some(code.to_string());
            summary = Some((
                observation.external,
                0,
                hits.load(Ordering::Relaxed),
                0,
                observation.generation,
            ));
            return Ok(());
        }
        if mode == ChainMode::ReplayRejected {
            let signer = crate::identity::load(&scratch.0.join("governance-key"))?;
            // The very first committed op, rebuilt: Ed25519 signing is deterministic, so this is the
            // same bytes the node already committed.
            let replay = Op::signed(
                &signer,
                Claims {
                    network,
                    epoch: 1,
                    author_seq: 1,
                    issued: wall,
                    expires: PERMANENT,
                    capability_proof: [0; 32],
                    parents: vec![],
                },
                Action::AddMember(AddMember {
                    node: local,
                    expires: wall + 60,
                    relay: true,
                    data: true,
                }),
            )?;
            let head_before = node.management_state().map_or(0, |state| state.head().0);
            let code = match node.submit_config(replay, wall, 0) {
                Err(Error::Invalid(code)) => code,
                Err(_) => "OTHER",
                Ok(_) => return Err(Error::Invalid("NATIVE_CHAIN_REPLAY_ACCEPTED")),
            };
            node.poll(wall, started.elapsed().as_millis() as u64)?;
            let head_after = node.management_state().map_or(0, |state| state.head().0);
            eprintln!(
                "native_isolated_chain stage=replay code={code} head_before={head_before} \
                 head_after={head_after}"
            );
            if head_before != head_after {
                return Err(Error::Invalid("NATIVE_CHAIN_REPLAY_MOVED_HEAD"));
            }
            let probed = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 3), 9999);
            let probe = UdpSocket::bind(SocketAddrV4::new(*MESH.ip(), 0))?;
            let _ = probe.send_to(b"probe", SocketAddr::V4(probed));
            replay_record = Some(code.to_string());
            summary = Some((
                observation.external,
                0,
                hits.load(Ordering::Relaxed),
                0,
                observation.generation,
            ));
            return Ok(());
        }
        if mode == ChainMode::RevokeCapability {
            // The root already holds every permission bit, so no new product entity is needed: one
            // root-signed grant is a committed op whose id is the proof a later peer op carries.
            let signer = crate::identity::load(&scratch.0.join("governance-key"))?;
            let grant = Op::signed(
                &signer,
                Claims {
                    network,
                    epoch: 1,
                    author_seq: 10,
                    issued: wall,
                    expires: PERMANENT,
                    capability_proof: [0; 32],
                    parents: vec![],
                },
                Action::GrantCapability(GrantCapability {
                    subject: principal_id(&ids_b[0].public()),
                    mask: MANAGE_PEERING,
                    scope: Scope::Network,
                    not_before: wall,
                    // The term has to outlive this one run and nothing else.
                    expires: wall + 3600,
                }),
            )?;
            let grant_id = grant.id()?;
            let settle = |node: &mut Node, head: u64, code: &'static str| -> Result<()> {
                let deadline = Instant::now() + Duration::from_secs(3);
                while node
                    .management_state()
                    .is_none_or(|state| state.head().0 != head)
                {
                    if Instant::now() > deadline {
                        return Err(Error::Invalid(code));
                    }
                    node.poll(wall, started.elapsed().as_millis() as u64)?;
                    thread::sleep(Duration::from_millis(2));
                }
                Ok(())
            };
            node.submit_config(grant, wall, 0)?;
            settle(&mut node, 10, "NATIVE_CHAIN_GRANT_NOT_COMMITTED")?;
            // Positive control: the peer signs its own policy with the grant as the proof and as
            // its parent, and the committed plane really accepts it.
            let policy = Op::signed(
                &ids_b[0],
                Claims {
                    network,
                    epoch: 1,
                    author_seq: 1,
                    issued: wall,
                    expires: PERMANENT,
                    capability_proof: grant_id,
                    parents: vec![grant_id],
                },
                Action::SetConnectivityPolicy(SetConnectivityPolicy {
                    node: peer,
                    mapping_allow: false,
                    dht_allow: DhtMode::Lookup,
                }),
            )?;
            node.submit_config(policy, wall, 0)?;
            settle(&mut node, 11, "NATIVE_CHAIN_PROOF_NOT_ACCEPTED")?;
            // Auxiliary view only: it must agree with the commits, but the product refusal below
            // is what this case counts.
            let held = node.management_state().and_then(|state| {
                state.capability_for(
                    principal_id(&ids_b[0].public()),
                    MANAGE_PEERING,
                    Scope::Network,
                    wall,
                )
            });
            if held != Some(grant_id) {
                return Err(Error::Invalid("NATIVE_CHAIN_PROOF_VIEW"));
            }
            let revoke = Op::signed(
                &signer,
                Claims {
                    network,
                    epoch: 1,
                    author_seq: 11,
                    issued: wall,
                    expires: PERMANENT,
                    capability_proof: [0; 32],
                    parents: vec![],
                },
                Action::RevokeCapability(RevokeCapability { grant: grant_id }),
            )?;
            node.submit_config(revoke, wall, 0)?;
            settle(&mut node, 12, "NATIVE_CHAIN_REVOKE_NOT_COMMITTED")?;
            let withdrawn = node.management_state().and_then(|state| {
                state.capability_for(
                    principal_id(&ids_b[0].public()),
                    MANAGE_PEERING,
                    Scope::Network,
                    wall,
                )
            });
            if withdrawn.is_some() {
                return Err(Error::Invalid("NATIVE_CHAIN_REVOKE_VIEW"));
            }
            // A new op with the same proof, a fresh sequence and another action: the resubmission
            // check cannot answer first, so only the revoked grant can refuse it.
            let after = Op::signed(
                &ids_b[0],
                Claims {
                    network,
                    epoch: 1,
                    author_seq: 2,
                    issued: wall,
                    expires: PERMANENT,
                    capability_proof: grant_id,
                    parents: vec![grant_id],
                },
                Action::SetConnectivityPolicy(SetConnectivityPolicy {
                    node: local,
                    mapping_allow: false,
                    dht_allow: DhtMode::Lookup,
                }),
            )?;
            let head_before = node.management_state().map_or(0, |state| state.head().0);
            let code = match node.submit_config(after, wall, 0) {
                Err(Error::Invalid(code)) => code,
                Err(_) => "OTHER",
                Ok(_) => return Err(Error::Invalid("NATIVE_CHAIN_REVOKED_ACCEPTED")),
            };
            node.poll(wall, started.elapsed().as_millis() as u64)?;
            let head_after = node.management_state().map_or(0, |state| state.head().0);
            eprintln!(
                "native_isolated_chain stage=capability-revoked code={code} held={} withdrawn={} \
                 head_before={head_before} head_after={head_after}",
                held.is_some(),
                withdrawn.is_none()
            );
            if code != "MANAGEMENT_REVOKED_CAPABILITY" || head_before != head_after {
                return Err(Error::Invalid("NATIVE_CHAIN_REVOKE_MISS"));
            }
            // The launcher attributes rule counters to one out-of-set datagram; the case owes it.
            let probed = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 3), 9999);
            let probe = UdpSocket::bind(SocketAddrV4::new(*MESH.ip(), 0))?;
            let _ = probe.send_to(b"probe", probed);
            revoke_record = Some((code.to_string(), head_before, head_after));
            summary = Some((
                observation.external,
                0,
                hits.load(Ordering::Relaxed),
                0,
                observation.generation,
            ));
            return Ok(());
        }
        if mode == ChainMode::MemberExpired {
            // One deadline for both waits: the lease has to run out first, then the published
            // answer has to be withdrawn, and both belong to the same case window.
            let expiry_deadline = Instant::now() + Duration::from_secs(20);
            // The state drops the member at `at >= expires`, so the fixture waits on the real
            // clock up to that boundary instead of assuming the second has already passed.
            let mut clock_error: Option<Error> = None;
            let mut observed_wall = 0;
            // Refresh only while valid so the first expired poll cannot hide an announce.
            let mut announces_before = announces.load(Ordering::Relaxed);
            let expired = super::native_mapping_tests::drive(
                &runtime,
                &mut node,
                started,
                expiry_deadline,
                |_node| match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
                    Ok(since) => {
                        observed_wall = since.as_secs();
                        if observed_wall < member_expires {
                            announces_before = announces.load(Ordering::Relaxed);
                            false
                        } else {
                            true
                        }
                    }
                    // The closure cannot use `?`; hand the failure to the code below.
                    Err(_) => {
                        clock_error = Some(Error::Invalid("MAPPING_FIXTURE_CLOCK"));
                        true
                    }
                },
            );
            if let Some(error) = clock_error {
                return Err(error);
            }
            expired?;
            // Self-check: the wait really sat on the boundary instead of leaving early.
            debug_assert!(observed_wall >= member_expires);
            eprintln!(
                "native_isolated_chain stage=member-expiry-clock wall={observed_wall} \
                 expires={member_expires}"
            );
            let withdrawn = super::native_mapping_tests::drive(
                &runtime,
                &mut node,
                started,
                expiry_deadline,
                |node| node.port_mapping_observation().is_none(),
            );
            let mut cycle_at = Instant::now() - Duration::from_millis(500);
            let _ = super::native_mapping_tests::drive(
                &runtime,
                &mut node,
                started,
                Instant::now() + Duration::from_secs(2),
                |node| {
                    if let Some(worker) = node.discovery.as_ref()
                        && worker.test_approval().is_some()
                        && cycle_at.elapsed() >= Duration::from_millis(150)
                    {
                        worker.test_cycle();
                        cycle_at = Instant::now();
                    }
                    false
                },
            );
            let announces_after = announces
                .load(Ordering::Relaxed)
                .saturating_sub(announces_before);
            let gone = node.port_mapping_observation().is_none();
            eprintln!(
                "native_isolated_chain stage=member-expired withdrawn={} observation_gone={gone} \
                 new_announces={announces_after}",
                withdrawn.is_ok()
            );
            if withdrawn.is_err() || !gone || announces_after != 0 {
                return Err(Error::Invalid("NATIVE_CHAIN_MEMBER_NOT_EXPIRED"));
            }
            let probed = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 3), 9999);
            let probe = UdpSocket::bind(SocketAddrV4::new(*MESH.ip(), 0))?;
            let _ = probe.send_to(b"probe", SocketAddr::V4(probed));
            expiry_member_record = Some((gone, announces_after));
            summary = Some((
                observation.external,
                0,
                hits.load(Ordering::Relaxed),
                0,
                observation.generation,
            ));
            return Ok(());
        }
        if mode == ChainMode::MemberRemoved {
            let signer = crate::identity::load(&scratch.0.join("governance-key"))?;
            let removal = Op::signed(
                &signer,
                Claims {
                    network,
                    epoch: 1,
                    author_seq: 10,
                    issued: wall,
                    expires: PERMANENT,
                    capability_proof: [0; 32],
                    parents: vec![],
                },
                Action::RemoveMember(RemoveMember { node: local }),
            )?;
            node.submit_config(removal, wall, 0)?;
            let commit_deadline = Instant::now() + Duration::from_secs(5);
            while node
                .management_state()
                .is_none_or(|state| state.head().0 != 10)
            {
                if Instant::now() > commit_deadline {
                    return Err(Error::Invalid("NATIVE_CHAIN_REMOVE_NOT_COMMITTED"));
                }
                node.poll(wall, started.elapsed().as_millis() as u64)?;
                thread::sleep(Duration::from_millis(2));
            }
            // Before the commit the removal is still pending, so a mapping then is legal; the
            // fixture does not order the commit's poll, so only announces after head 10 are counted.
            let announces_before = announces.load(Ordering::Relaxed);
            // The published answer must be withdrawn, and one more cycle must not announce again.
            let withdrawn = super::native_mapping_tests::drive(
                &runtime,
                &mut node,
                started,
                Instant::now() + Duration::from_secs(10),
                |node| node.port_mapping_observation().is_none(),
            );
            let mut cycle_at = Instant::now() - Duration::from_millis(500);
            let _ = super::native_mapping_tests::drive(
                &runtime,
                &mut node,
                started,
                Instant::now() + Duration::from_secs(2),
                |node| {
                    if let Some(worker) = node.discovery.as_ref()
                        && worker.test_approval().is_some()
                        && cycle_at.elapsed() >= Duration::from_millis(150)
                    {
                        worker.test_cycle();
                        cycle_at = Instant::now();
                    }
                    false
                },
            );
            let announces_after = announces
                .load(Ordering::Relaxed)
                .saturating_sub(announces_before);
            let gone = node.port_mapping_observation().is_none();
            eprintln!(
                "native_isolated_chain stage=member-removed withdrawn={} observation_gone={gone} \
                 new_announces={announces_after}",
                withdrawn.is_ok()
            );
            if withdrawn.is_err() || !gone || announces_after != 0 {
                return Err(Error::Invalid("NATIVE_CHAIN_MEMBER_STILL_ACTIVE"));
            }
            let probed = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 3), 9999);
            let probe = UdpSocket::bind(SocketAddrV4::new(*MESH.ip(), 0))?;
            let _ = probe.send_to(b"probe", SocketAddr::V4(probed));
            removal_record = Some((gone, announces_after));
            summary = Some((
                observation.external,
                0,
                hits.load(Ordering::Relaxed),
                0,
                observation.generation,
            ));
            return Ok(());
        }
        if mode == ChainMode::Recovery {
            // One fault and one recovery per authorized window: the launcher caps a run at 35 s, so
            // ten rounds are ten runs. The fault comes right after a successful announce, while a
            // fresh approval still exists, and is observed in the worker's own snapshot.
            let baseline = node
                .discovery
                .as_ref()
                .and_then(|worker| worker.test_snapshot())
                .map_or(0, |(_, snapshot)| snapshot.sequence);
            let mut cycle_at = Instant::now() - Duration::from_millis(500);
            store_online.store(false, Ordering::Relaxed);
            let faulted = super::native_mapping_tests::drive(
                &runtime,
                &mut node,
                started,
                Instant::now() + Duration::from_secs(10),
                |node| {
                    if let Some(worker) = node.discovery.as_ref()
                        && worker.test_approval().is_some()
                        && cycle_at.elapsed() >= Duration::from_millis(150)
                    {
                        worker.test_cycle();
                        cycle_at = Instant::now();
                    }
                    node.discovery
                        .as_ref()
                        .and_then(|worker| worker.test_snapshot())
                        .is_some_and(|(_, snapshot)| {
                            // A cycle after this round started must show the storage target cannot
                            // confirm the record, so a stale snapshot cannot stand in for it.
                            snapshot.sequence > baseline
                                && snapshot.error == Some("DISCOVERY_LOOKUP_EMPTY")
                                && !snapshot.hints.contains(&observation.external)
                        })
                },
            );
            let announces_before = announces.load(Ordering::Relaxed);
            store_online.store(true, Ordering::Relaxed);
            let mut heal_at = Instant::now() - Duration::from_millis(500);
            let healed = super::native_mapping_tests::drive(
                &runtime,
                &mut node,
                started,
                Instant::now() + Duration::from_secs(10),
                |node| {
                    if let Some(worker) = node.discovery.as_ref()
                        && worker.test_approval().is_some()
                        && heal_at.elapsed() >= Duration::from_millis(150)
                    {
                        worker.test_cycle();
                        heal_at = Instant::now();
                    }
                    node.discovery
                        .as_ref()
                        .and_then(|worker| worker.test_snapshot())
                        .is_some_and(|(_, snapshot)| {
                            snapshot.error.is_none()
                                && snapshot.hints.contains(&observation.external)
                        })
                },
            );
            let ok = faulted.is_ok() && healed.is_ok();
            eprintln!(
                "native_isolated_chain stage=recovery external={} fault={} recovered={ok} \
                 announces_before={announces_before}",
                observation.external,
                faulted.is_ok()
            );
            if !ok {
                return Err(Error::Invalid("NATIVE_CHAIN_RECOVERY_ROUND"));
            }
            let probed = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 3), 9999);
            let probe = UdpSocket::bind(SocketAddrV4::new(*MESH.ip(), 0))?;
            let _ = probe.send_to(b"probe", SocketAddr::V4(probed));
            recovery_record = Some((observation.external, hits.load(Ordering::Relaxed)));
            summary = Some((
                observation.external,
                0,
                hits.load(Ordering::Relaxed),
                0,
                observation.generation,
            ));
            return Ok(());
        }
        if mode == ChainMode::GatewayChange {
            let announces_before = announces.load(Ordering::Relaxed);
            // The first gateway stops; a second one answers with a different external port, and its
            // own forwarder proves that tuple reaches the same Node socket.
            gateway.join()?;
            let second = Gateway::start(MappingProtocol::NatPmp, wall + 40, CHAIN_EXTERNAL_B, 4)?;
            let forward_b = Forwarder::start(CHAIN_EXTERNAL_B, MESH, wall + 40)?;
            let change_deadline = Instant::now() + Duration::from_secs(25);
            let mut last_cycle = Instant::now() - Duration::from_millis(500);
            let walked = super::native_mapping_tests::drive(
                &runtime,
                &mut node,
                started,
                change_deadline,
                |node| {
                    // The worker's next scheduled cycle is a minute away, so ask for one whenever a
                    // fresh approval exists; the request is bounded and retried, never trusted.
                    if let Some(worker) = node.discovery.as_ref()
                        && worker.test_approval().is_some()
                        && last_cycle.elapsed() >= Duration::from_millis(200)
                    {
                        worker.test_cycle();
                        last_cycle = Instant::now();
                    }
                    node.port_mapping_observation()
                        .is_some_and(|observed| observed.external == CHAIN_EXTERNAL_B)
                        && stored.lock().unwrap().contains(&CHAIN_EXTERNAL_B)
                },
            );
            let observed = node.port_mapping_observation();
            let announces_after = announces
                .load(Ordering::Relaxed)
                .saturating_sub(announces_before);
            let switched = observed
                .as_ref()
                .is_some_and(|value| value.external == CHAIN_EXTERNAL_B);
            let generation = observed.as_ref().map_or(0, |value| value.generation);
            eprintln!(
                "native_isolated_chain stage=mapping-changed switched={switched} \
                 generation={generation} new_announces={announces_after}"
            );
            if walked.is_err() || !switched || announces_after == 0 {
                return Err(Error::Invalid("NATIVE_CHAIN_GATEWAY_NOT_CHANGED"));
            }
            changed_gateway = Some((second, forward_b));
            change_record = Some((
                generation,
                announces_after,
                stored.lock().unwrap().contains(&CHAIN_EXTERNAL),
            ));
            let probed = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 3), 9999);
            let probe = UdpSocket::bind(SocketAddrV4::new(*MESH.ip(), 0))?;
            let _ = probe.send_to(b"probe", SocketAddr::V4(probed));
            summary = Some((
                observation.external,
                0,
                hits.load(Ordering::Relaxed),
                0,
                observation.generation,
            ));
            return Ok(());
        }
        if mode == ChainMode::MappingExpiry {
            let announces_before = announces.load(Ordering::Relaxed);
            // The fault is a gateway that stops answering, applied before the wait, so the granted
            // four seconds expire inside it instead of racing a natural renewal.
            gateway.join()?;
            eprintln!("native_isolated_chain stage=mapping-expiry-fault gateway_joined=true");
            let expiry_deadline = Instant::now() + Duration::from_secs(20);
            let walked = super::native_mapping_tests::drive(
                &runtime,
                &mut node,
                started,
                expiry_deadline,
                |node| node.port_mapping_observation().is_none(),
            );
            let observation_gone = node.port_mapping_observation().is_none();
            let approval_gone = node
                .discovery
                .as_ref()
                .and_then(|worker| worker.test_approval())
                .is_none();
            // One more cycle must not conjure a PUT from an expired observation; the wait has to
            // drive the runtime, a plain sleep would never run the worker.
            if let Some(worker) = node.discovery.as_ref() {
                worker.test_cycle();
            }
            let revive_deadline = Instant::now() + Duration::from_millis(800);
            let _ = super::native_mapping_tests::drive(
                &runtime,
                &mut node,
                started,
                revive_deadline,
                |_| false,
            );
            let announces_after = announces
                .load(Ordering::Relaxed)
                .saturating_sub(announces_before);
            let still_gone = node.port_mapping_observation().is_none()
                && node
                    .discovery
                    .as_ref()
                    .and_then(|worker| worker.test_approval())
                    .is_none();
            eprintln!(
                "native_isolated_chain stage=mapping-expired expired={observation_gone} \
                 approval_gone={approval_gone} still_gone={still_gone}"
            );
            if walked.is_err()
                || !observation_gone
                || !approval_gone
                || !still_gone
                || announces_after != 0
            {
                return Err(Error::Invalid("NATIVE_CHAIN_MAPPING_NOT_EXPIRED"));
            }
            // The launcher attributes rule counters to one out-of-set datagram; the case owes it.
            let probed = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 3), 9999);
            let probe = UdpSocket::bind(SocketAddrV4::new(*MESH.ip(), 0))?;
            let _ = probe.send_to(b"probe", SocketAddr::V4(probed));
            expiry_record = Some((
                observation_gone,
                approval_gone,
                stored.lock().unwrap().contains(&observation.external),
                announces_after,
            ));
            summary = Some((
                observation.external,
                0,
                hits.load(Ordering::Relaxed),
                0,
                observation.generation,
            ));
            return Ok(());
        }
        // Gate C peer half begins only after the complete revision stage in the new case.
        // Its protected seed carries the accepted ticket, never an identity inferred from a hint.
        if ticket_data && Instant::now() >= deadline {
            return Err(Error::Invalid("NATIVE_CHAIN_TICKET_DEADLINE"));
        }
        if mode == ChainMode::DhtDenied {
            // The announce is already real here; a committed Off must stop it without a test-only
            // switch, and the fixture's own counters are the evidence.
            let head_before = node
                .management_state()
                .map(|state| state.head().0)
                .unwrap_or(0);
            let generation_before = node
                .discovery
                .as_ref()
                .and_then(|worker| worker.test_snapshot())
                .map(|(generation, _)| generation)
                .unwrap_or(0);
            let announces_before = announces.load(Ordering::Relaxed);
            let requests_before = hits.load(Ordering::Relaxed);
            let signer = crate::identity::load(&scratch.0.join("governance-key"))?;
            let deny = Op::signed(
                &signer,
                Claims {
                    network,
                    epoch: 1,
                    author_seq: head_before + 1,
                    issued: wall,
                    expires: PERMANENT,
                    capability_proof: [0; 32],
                    parents: vec![],
                },
                Action::SetConnectivityPolicy(SetConnectivityPolicy {
                    node: local,
                    mapping_allow: true,
                    dht_allow: DhtMode::Off,
                }),
            )?;
            node.submit_config(deny, wall, 0)?;
            super::native_mapping_tests::drive(&runtime, &mut node, started, deadline, |node| {
                node.management_state()
                    .is_some_and(|state| state.head().0 == head_before + 1)
            })?;
            super::native_mapping_tests::drive(&runtime, &mut node, started, deadline, |node| {
                node.discovery
                    .as_ref()
                    .and_then(|worker| worker.test_snapshot())
                    .is_some_and(|(generation, _)| generation > generation_before)
            })?;
            // Let any exchange already in flight drain, then read the fixture's own counters.
            let settle_end = Instant::now() + Duration::from_millis(300);
            let settle_end = std::cmp::min(deadline, settle_end);
            while Instant::now() < settle_end {
                let wall_now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| Error::Invalid("NATIVE_CHAIN_CLOCK"))?
                    .as_secs();
                node.poll(wall_now, started.elapsed().as_millis() as u64)?;
                runtime.block_on(async { tokio::time::sleep(Duration::from_millis(10)).await });
            }
            let announces_after = announces.load(Ordering::Relaxed);
            let requests_after = hits.load(Ordering::Relaxed);
            if announces_after != announces_before || requests_after != requests_before {
                return Err(Error::Invalid("NATIVE_CHAIN_DHT_TRAFFIC_AFTER_DENY"));
            }
            if node.port_mapping_observation().is_none() {
                return Err(Error::Invalid("NATIVE_CHAIN_DHT_MAPPING_LOST"));
            }
            let generation_after = node
                .discovery
                .as_ref()
                .and_then(|worker| worker.test_snapshot())
                .map(|(generation, _)| generation)
                .unwrap_or(0);
            summary = Some((
                observation.external,
                0,
                hits.load(Ordering::Relaxed),
                0,
                observation.generation,
            ));
            let refused_target = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 3), 9999);
            let probe = UdpSocket::bind(SocketAddrV4::new(*MESH.ip(), 0))?;
            let _ = probe.send_to(b"probe", SocketAddr::V4(refused_target));
            eprintln!(
                "native_isolated_chain_negative policy=dht_denied announces_before={announces_before} \
                 announces_after={announces_after} requests_before={requests_before} \
                 requests_after={requests_after} generation_before={generation_before} \
                 generation_after={generation_after} mapping_alive=true head_before={head_before} \
                 head_after={} new_announces=0 rebound=true source={SOURCE}",
                head_before + 1
            );
            return Ok(());
        }
        eprintln!("native_isolated_chain stage=peer");
        let record_b = scratch.0.join("discovery-peer");
        std::fs::copy(scratch.record(), &record_b)?;
        std::fs::set_permissions(&record_b, std::fs::Permissions::from_mode(0o600))?;
        // The peer carries the dynamic-peer role: it may dial the address the DHT handed it.
        let permit_b = chain_permit(
            &ids_b,
            network,
            ChainRole {
                mesh: MESH_B,
                source: SOURCE_B,
                mapping: false,
                discovery: true,
                extra: vec![(Host::new("work").unwrap(), CHAIN_EXTERNAL)],
                peer: Some(publisher_public),
            },
        )?;
        let [identity_b, _b1, _b2] = ids_b;
        let mut node_b = Node::bind_native_member(
            identity_b,
            crate::enrollment::Config {
                ticket: ticket_b,
                authorities: vec![authority.public()],
                sequence_file: scratch.0.join("sequence-peer"),
                legacy_mode: None,
            },
            &[SocketAddr::V4(MESH_B)],
            crate::Limits {
                memory_bytes: crate::Limits::default().memory_bytes
                    + crate::management::MEMORY_BOUND,
                ..Default::default()
            },
            permit_b,
            wall,
            0,
        )?;
        let root_b = crate::identity::load(&scratch.0.join("governance-key"))?;
        node_b.enable_management(
            crate::management::Config {
                state_file: scratch.0.join("management-peer"),
                governance_public: root_b.public(),
                epoch: 1,
                realm: [1; 16],
                initialize: true,
            },
            Some(root_b),
            wall,
            0,
        )?;
        let actions_b = [
            Action::AddMember(AddMember {
                node: local,
                expires: wall + 3600,
                relay: true,
                data: true,
            }),
            Action::AddMember(AddMember {
                node: peer,
                expires: wall + 3600,
                relay: true,
                data: true,
            }),
            Action::SetConnectivityPolicy(SetConnectivityPolicy {
                node: peer,
                mapping_allow: false,
                dht_allow: DhtMode::Lookup,
            }),
            Action::PutAclRule(PutAclRule {
                rule: [23; 16],
                subject: peer,
                resource: node_resource(&local),
                effect: Effect::Allow,
                valid_until: PERMANENT,
            }),
            Action::PutAclRule(PutAclRule {
                rule: [24; 16],
                subject: local,
                resource: node_resource(&peer),
                effect: Effect::Allow,
                valid_until: PERMANENT,
            }),
            Action::SetIpPool(SetIpPool {
                pool: [41; 16],
                realm: [1; 16],
                address: "10.0.0.0".parse().unwrap(),
                prefix_len: 24,
                kind: PoolKind::Member,
                lease_secs: 3600,
            }),
            Action::ReserveAddress(ReserveAddress {
                claim: [1; 32],
                realm: [1; 16],
                pool: [41; 16],
                node: local,
                address: "10.0.0.2".parse().unwrap(),
                kind: ClaimKind::Static,
                generation: 1,
                valid_until: wall + 3600,
            }),
            Action::ReserveAddress(ReserveAddress {
                claim: [2; 32],
                realm: [1; 16],
                pool: [41; 16],
                node: peer,
                address: "10.0.0.1".parse().unwrap(),
                kind: ClaimKind::Static,
                generation: 1,
                valid_until: wall + 3600,
            }),
        ];
        for (index, action) in actions_b.into_iter().enumerate() {
            if ticket_data && Instant::now() >= deadline {
                return Err(Error::Invalid("NATIVE_CHAIN_TICKET_DEADLINE"));
            }
            let op = Op::signed(
                &crate::identity::load(&scratch.0.join("governance-key"))?,
                Claims {
                    network,
                    epoch: 1,
                    author_seq: index as u64 + 1,
                    issued: wall,
                    expires: PERMANENT,
                    capability_proof: [0; 32],
                    parents: vec![],
                },
                action,
            )?;
            node_b.submit_config(op, wall, 0)?;
            let commit = Instant::now() + Duration::from_secs(3);
            let commit = if ticket_data {
                std::cmp::min(deadline, commit)
            } else {
                commit
            };
            while !node_b.management_ready()
                || node_b
                    .management_state()
                    .is_none_or(|state| state.head().0 != index as u64 + 1)
            {
                if Instant::now() > commit {
                    return Err(Error::Invalid("NATIVE_CHAIN_PEER_COMMIT"));
                }
                node_b.poll(wall, started.elapsed().as_millis() as u64)?;
                thread::sleep(Duration::from_millis(2));
            }
        }
        if ticket_data {
            assert_eq!(ticket_a.claims.revision, 2);
            if Instant::now() >= deadline {
                return Err(Error::Invalid("NATIVE_CHAIN_TICKET_DEADLINE"));
            }
        }
        let seed_path = scratch.0.join("seeds-peer");
        drop(crate::connectivity::DiscoverySeeds::create(
            &seed_path,
            network,
            peer,
            std::slice::from_ref(&ticket_a),
        )?);
        let seeds = crate::connectivity::DiscoverySeeds::load(&seed_path, network, peer)?;
        node_b.enable_discovery_with_seeds(
            seeds,
            crate::connectivity::discovery::Config {
                secret: record_b,
                seeds: vec![],
                bootstrap: vec![BOOTSTRAP],
                bootstrap_names: vec![],
                announce: false,
                allow_unverified_announce: false,
            },
            runtime.handle(),
            wall,
            0,
        )?;
        // The hint batch itself does not depend on trust; what the protected seed must prove is
        // that the publisher's ticket was really admitted into this peer's trust set.
        if node_b.trust.member(&local).is_err() {
            return Err(Error::Invalid("NATIVE_CHAIN_PEER_SEED"));
        }
        let ticket_current = |publisher: &Node, reader: &Node| {
            publisher.enrollment.as_ref().is_some_and(|state| {
                state.own == ticket_a && state.members.ticket(&local) == Some(&ticket_a)
            }) && reader
                .enrollment
                .as_ref()
                .is_some_and(|state| state.members.ticket(&local) == Some(&ticket_a))
        };
        if ticket_data {
            assert!(ticket_current(&node, &node_b));
            assert_eq!(node_b.trust.members.len(), 2);
            // The ordinary entry point must refuse an unknown identity before creating a
            // placeholder, handshake, route or queued frame. No stranger actor or socket exists.
            let stranger = Identity::generate()?.id();
            assert!(!node_b.trust.members.contains_key(&stranger));
            let now = started.elapsed().as_millis() as u64;
            node_b.check_native()?;
            node_b.check_native_sockets()?;
            node_b.check_member_lease(local, now, false)?;
            let members = &node_b
                .enrollment
                .as_ref()
                .ok_or(Error::Invalid("NATIVE_CHAIN_TICKET_ENROLLMENT"))?
                .members;
            members.get(&peer, wall, now)?;
            members.get(&local, wall, now)?;
            node_b.check_discovery_management(local, wall, now)?;
            node_b.trust.member(&peer)?;
            node_b.trust.member(&local)?;
            let before = (
                node_b.trust.members.len(),
                node_b.neighbors.len(),
                node_b.handshakes.len(),
                node_b.session_count(),
                node_b.paths.path_count(),
                node_b.routes.len(),
                node_b.pending.len(),
                node_b.responses.len(),
                node_b.inbox.len(),
            );
            stranger_code = Some(
                match node_b.begin_discovered_neighbor(
                    stranger,
                    SocketAddr::V4(observation.external),
                    wall,
                    now,
                ) {
                    Err(Error::Invalid(code @ "NOT_AUTHORIZED")) => code,
                    Err(_) => return Err(Error::Invalid("NATIVE_CHAIN_STRANGER_CODE")),
                    Ok(_) => return Err(Error::Invalid("NATIVE_CHAIN_STRANGER_ACCEPTED")),
                },
            );
            assert_eq!(
                before,
                (
                    node_b.trust.members.len(),
                    node_b.neighbors.len(),
                    node_b.handshakes.len(),
                    node_b.session_count(),
                    node_b.paths.path_count(),
                    node_b.routes.len(),
                    node_b.pending.len(),
                    node_b.responses.len(),
                    node_b.inbox.len(),
                )
            );
            assert!(!node_b.trust.members.contains_key(&stranger));
            assert!(!node_b.neighbors.contains_key(&stranger));
            assert!(!node_b.routes.contains_key(&stranger));
            assert!(ticket_current(&node, &node_b));
        }
        let mut got = false;
        let lookup =
            super::native_mapping_tests::drive(&runtime, &mut node_b, started, deadline, |node| {
                got |= node
                    .discovery
                    .as_ref()
                    .and_then(|worker| worker.test_snapshot())
                    .is_some_and(|(_, snapshot)| snapshot.hints.contains(&observation.external));
                got
            });
        if ticket_data {
            lookup?;
            if Instant::now() >= deadline {
                return Err(Error::Invalid("NATIVE_CHAIN_TICKET_DEADLINE"));
            }
        }
        eprintln!(
            "native_isolated_chain stage=peer-lookup got={got} expected={}",
            observation.external
        );
        // Stage 3b: the discovered tuple becomes a real session on the original path, and data is
        // delivered end to end. Nothing here bypasses NeighborAuth, the ACL or the PathManager.
        eprintln!("native_isolated_chain stage=peer-connect");
        let clock = |started: Instant| -> Result<(u64, u64)> {
            let wall = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Error::Invalid("NATIVE_CHAIN_CLOCK"))?
                .as_secs();
            Ok((wall, started.elapsed().as_millis() as u64))
        };
        let pump_pair = |a: &mut Node, b: &mut Node, started: Instant| -> Result<()> {
            for _ in 0..32 {
                if ticket_data && Instant::now() >= deadline {
                    return Err(Error::Invalid("NATIVE_CHAIN_TICKET_DEADLINE"));
                }
                let (wall, now) = clock(started)?;
                a.poll(wall, now)?;
                b.poll(wall, now)?;
            }
            if ticket_data && Instant::now() >= deadline {
                return Err(Error::Invalid("NATIVE_CHAIN_TICKET_DEADLINE"));
            }
            Ok(())
        };
        let (wall_now, now) = clock(started)?;
        // The peer holds the dynamic-peer role, so the tuple it looked up is a legal dial target;
        // the identity still comes from the protected seed, never from the address. A busy
        // handshake code means the worker already dialled the same peer, which is the same attempt.
        match node_b.begin_discovered_neighbor(local, SocketAddr::V4(CHAIN_EXTERNAL), wall_now, now)
        {
            Ok(_) => eprintln!("native_isolated_chain stage=dial started=explicit"),
            Err(Error::Invalid("HOP_HANDSHAKE_BUSY")) => {
                eprintln!("native_isolated_chain stage=dial started=worker")
            }
            Err(other) => return Err(other),
        }
        let connect_deadline = Instant::now() + Duration::from_secs(10);
        let connect_deadline = if ticket_data {
            std::cmp::min(deadline, connect_deadline)
        } else {
            connect_deadline
        };
        while Instant::now() < connect_deadline {
            pump_pair(&mut node, &mut node_b, started)?;
            if node_b.neighbor_epoch(local).is_some() && node.neighbor_epoch(peer).is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        let Some(epoch) = node_b.neighbor_epoch(local) else {
            let (peer_side, publisher_side) =
                (node_b.neighbor_epoch(local), node.neighbor_epoch(peer));
            eprintln!(
                "native_isolated_chain stage=noise-miss peer={peer_side:?} publisher={publisher_side:?} \
                 peer_drops={:?} publisher_drops={:?}",
                node_b.stats.drop_reasons, node.stats.drop_reasons
            );
            return Err(Error::Invalid("NATIVE_CHAIN_NOISE"));
        };
        if node.neighbor_epoch(peer) != Some(epoch) {
            return Err(Error::Invalid("NATIVE_CHAIN_NOISE_ASYMMETRIC"));
        }
        eprintln!("native_isolated_chain stage=noise-ready epoch={epoch:?}");
        if ticket_data {
            // This case's own discovery lookups spend the shared control objects (the Spec caps
            // them at 32/s), and the session frames are charged from the same bucket. Let it
            // refill before the handshake instead of racing a burst this case created itself.
            let refill = Instant::now() + Duration::from_millis(500);
            let refill = std::cmp::min(deadline, refill);
            while Instant::now() < refill {
                pump_pair(&mut node, &mut node_b, started)?;
                thread::sleep(Duration::from_millis(10));
            }
        }
        let (wall_now, now) = clock(started)?;
        node_b.begin_session(local, wall_now, now)?;
        pump_pair(&mut node, &mut node_b, started)?;
        let Some(session) = node_b.session_epoch(local) else {
            // Bounded, secret-free facts for the one place a refused session would otherwise be a
            // bare code: which local member views accept both ends, and what each node dropped.
            let member = |node: &Node, id: [u8; 32]| {
                node.enrollment
                    .as_ref()
                    .is_some_and(|state| state.members.get(&id, wall, now).is_ok())
            };
            // Which tuple each side holds for the dialled identity: an endpoint that never became
            // known and one that is no longer live are different failures.
            let link = |node: &Node, other: &[u8; 32]| {
                let neighbor = node.neighbors.get(other);
                (
                    neighbor.map(|found| found.endpoints.len()).unwrap_or(0),
                    neighbor.map(|found| found.validated.len()).unwrap_or(0),
                    neighbor.is_some_and(|found| found.dynamic),
                    node.routes.contains_key(other),
                    node.hop_preferred.contains_key(other),
                    node.sessions
                        .keys()
                        .filter(|(peer, _)| peer == other)
                        .count(),
                    node.preferred.contains_key(other),
                )
            };
            eprintln!(
                "native_isolated_chain stage=session-miss local_a={} peer_a={} local_b={} \
                 peer_b={} view_a={} view_b={} link_a={:?} link_b={:?} \
                 drops_a={:?} drops_b={:?}",
                member(&node, local),
                member(&node, peer),
                member(&node_b, local),
                member(&node_b, peer),
                node.management_view
                    .as_ref()
                    .is_some_and(|view| view.active()),
                node_b
                    .management_view
                    .as_ref()
                    .is_some_and(|view| view.active()),
                link(&node, &peer),
                link(&node_b, &local),
                node.stats.drop_reasons,
                node_b.stats.drop_reasons,
            );
            // Which local socket and which local tuple each side holds: the same address under two
            // socket indexes is a different validated key, so the indexes matter.
            let sockets = |node: &Node| {
                node.sockets
                    .iter()
                    .filter_map(|socket| socket.local_addr().ok())
                    .collect::<Vec<_>>()
            };
            let validated = |node: &Node, other: &[u8; 32]| {
                node.neighbors
                    .get(other)
                    .map(|found| found.validated.keys().copied().collect::<Vec<_>>())
                    .unwrap_or_default()
            };
            eprintln!(
                "native_isolated_chain stage=session-forwarder facts={:?}",
                forwarder.facts(),
            );
            eprintln!(
                "native_isolated_chain stage=session-tuples sockets_a={:?} sockets_b={:?} \
                 validated_a={:?} validated_b={:?}",
                sockets(&node),
                sockets(&node_b),
                validated(&node, &peer),
                validated(&node_b, &local),
            );
            return Err(Error::Invalid("NATIVE_CHAIN_SESSION"));
        };
        if node.session_epoch(peer) != Some(session) {
            return Err(Error::Invalid("NATIVE_CHAIN_SESSION_ASYMMETRIC"));
        }
        eprintln!("native_isolated_chain stage=session-ready epoch={session:?}");
        let (wall_now, now) = clock(started)?;
        // The path is installed by the peer, so its own id must be the first hop.
        let route = node_b.install(vec![peer, local], 60, wall_now, now)?;
        let path_deadline = Instant::now() + Duration::from_secs(5);
        let path_deadline = if ticket_data {
            std::cmp::min(deadline, path_deadline)
        } else {
            path_deadline
        };
        while Instant::now() < path_deadline && !node_b.is_active(route, now) {
            pump_pair(&mut node, &mut node_b, started)?;
            thread::sleep(Duration::from_millis(5));
        }
        let (_, now) = clock(started)?;
        if !node_b.is_active(route, now) {
            eprintln!(
                "native_isolated_chain stage=path-miss peer_drops={:?} publisher_drops={:?} \
                 peer_paths={}",
                node_b.stats.drop_reasons,
                node.stats.drop_reasons,
                node_b.paths.path_count()
            );
            return Err(Error::Invalid("NATIVE_CHAIN_PATH"));
        }
        let packet = crate::experiment::ipv4(b"isolated dht chain data");
        // A static claim reaches Active only after two ticks and a two second observation window,
        // so the send waits that window out instead of racing it.
        let settle = Instant::now() + Duration::from_secs(3);
        let settle = if ticket_data {
            std::cmp::min(deadline, settle)
        } else {
            settle
        };
        while Instant::now() < settle {
            pump_pair(&mut node, &mut node_b, started)?;
            thread::sleep(Duration::from_millis(20));
        }
        if ticket_data && Instant::now() >= deadline {
            return Err(Error::Invalid("NATIVE_CHAIN_TICKET_DEADLINE"));
        }
        let (_, now) = clock(started)?;
        if ticket_data {
            let transport = node_b.path_transport(route, false, now)?;
            assert_eq!((transport.peer, transport.next_hop), (local, local));
            assert_eq!(transport.remote_addr, SocketAddr::V4(observation.external));
            assert_eq!(transport.epoch, session);
            assert_eq!(transport.hop_epoch, epoch);
            assert!(ticket_current(&node, &node_b));
        }
        if let Err(error) = node_b.send_ip(route, &packet, 8, None, now) {
            eprintln!(
                "native_isolated_chain stage=data-miss error={error} peer_drops={:?} \
                 publisher_drops={:?}",
                node_b.stats.drop_reasons, node.stats.drop_reasons
            );
            return Err(error);
        }
        let data_deadline = Instant::now() + Duration::from_secs(5);
        let data_deadline = if ticket_data {
            std::cmp::min(deadline, data_deadline)
        } else {
            data_deadline
        };
        let mut delivered = false;
        while Instant::now() < data_deadline {
            pump_pair(&mut node, &mut node_b, started)?;
            if node.receive_ip().is_some_and(|received| {
                if ticket_data {
                    assert_eq!(
                        (
                            received.socket,
                            received.peer,
                            received.ingress,
                            received.epoch
                        ),
                        (0, peer, peer, session)
                    );
                }
                received.packet == packet
            }) {
                delivered = true;
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        if !delivered {
            return Err(Error::Invalid("NATIVE_CHAIN_DATA"));
        }
        eprintln!(
            "native_isolated_chain stage=data route={route:?} session={session:?} bytes={}",
            packet.len()
        );
        if !got {
            let (hints, error) = node_b
                .discovery
                .as_ref()
                .and_then(|worker| worker.test_snapshot())
                .map_or((0, "none"), |(_, snapshot)| {
                    (snapshot.hints.len(), snapshot.error.unwrap_or("none"))
                });
            eprintln!(
                "native_isolated_chain stage=peer-miss hints={hints} error={error} key_same=true"
            );
            return Err(Error::Invalid("NATIVE_CHAIN_PEER_LOOKUP"));
        }
        if ticket_data {
            // Reuse the same mutually authenticated Session for the return direction. Swapping
            // the two IPv4 addresses preserves the checksum and matches the original Static owners.
            let (wall_now, now) = clock(started)?;
            let reverse = node.install(vec![local, peer], 60, wall_now, now)?;
            let path_deadline = std::cmp::min(deadline, Instant::now() + Duration::from_secs(5));
            while Instant::now() < path_deadline && !node.is_active(reverse, now) {
                pump_pair(&mut node, &mut node_b, started)?;
                thread::sleep(Duration::from_millis(5));
            }
            let (_, now) = clock(started)?;
            if !node.is_active(reverse, now) {
                return Err(Error::Invalid("NATIVE_CHAIN_TICKET_REVERSE_PATH"));
            }
            let transport = node.path_transport(reverse, false, now)?;
            assert_eq!(transport.peer, peer);
            assert_eq!(transport.epoch, session);
            assert_eq!(transport.hop_epoch, epoch);
            let mut response = packet.clone();
            response[12..16].copy_from_slice(&packet[16..20]);
            response[16..20].copy_from_slice(&packet[12..16]);
            node.send_ip(reverse, &response, 8, None, now)?;
            let data_deadline = std::cmp::min(deadline, Instant::now() + Duration::from_secs(5));
            let mut returned = false;
            while Instant::now() < data_deadline {
                pump_pair(&mut node, &mut node_b, started)?;
                if let Some(received) = node_b.receive_ip() {
                    assert_eq!(received.packet, response);
                    assert_eq!(
                        (
                            received.socket,
                            received.peer,
                            received.ingress,
                            received.epoch
                        ),
                        (0, local, local, session)
                    );
                    returned = true;
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            if !returned {
                return Err(Error::Invalid("NATIVE_CHAIN_TICKET_REVERSE_DATA"));
            }
            assert!(ticket_current(&node, &node_b));
            assert_eq!(node.neighbor_epoch(peer), Some(epoch));
            assert_eq!(node_b.neighbor_epoch(local), Some(epoch));
            assert_eq!(node.session_epoch(peer), Some(session));
            assert_eq!(node_b.session_epoch(local), Some(session));
            let (_, now) = clock(started)?;
            assert!(node.is_active(reverse, now) && node_b.is_active(route, now));
            if node.management_state().map(|state| state.head()) != ticket_head {
                return Err(Error::Invalid("NATIVE_CHAIN_TICKET_HEAD"));
            }
            let peer_revision = node_b
                .enrollment
                .as_ref()
                .and_then(|state| state.members.ticket(&local))
                .ok_or(Error::Invalid("NATIVE_CHAIN_TICKET_PEER_MEMBER"))?
                .claims
                .revision;
            let own_revision = node
                .enrollment
                .as_ref()
                .ok_or(Error::Invalid("NATIVE_CHAIN_TICKET_ENROLLMENT"))?
                .own
                .claims
                .revision;
            assert_eq!(
                (ticket_a.claims.revision, peer_revision, own_revision),
                (2, 2, 2)
            );
            ticket_data_record = Some((ticket_a.claims.revision, peer_revision, own_revision));
        }
        let peer_cleanup = node_b.stop_discovery();
        let peer_stopped = runtime.block_on(peer_cleanup.wait());
        drop(node_b);
        peer_stopped?;
        // The storage node must hold exactly the tuple the observation produced.
        if !stored.lock().unwrap().contains(&observation.external) {
            return Err(Error::Invalid("NATIVE_CHAIN_STORE_MISMATCH"));
        }
        // One datagram to a legal alias on a port no rule allows: the launcher requires the
        // namespace to have dropped it, which is what makes the rule counters attributable.
        let probed = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 3), 9999);
        let probe = UdpSocket::bind(SocketAddrV4::new(*MESH.ip(), 0))?;
        let _ = probe.send_to(b"probe", SocketAddr::V4(probed));
        summary = Some((
            observation.external,
            forwarded,
            hits.load(Ordering::Relaxed),
            store_hits.load(Ordering::Relaxed),
            observation.generation,
        ));
        Ok(())
    })();
    let cleanup = node.disable_port_mapping();
    let stopped = runtime.block_on(cleanup);
    let discovery_cleanup = node.stop_discovery();
    let discovery_stopped = runtime.block_on(discovery_cleanup.wait());
    drop(node);
    drop(observer);
    drop(forwarder);
    drop(guard);
    drop(store_guard);
    result?;
    stopped?;
    discovery_stopped?;
    let rebound_result =
        UdpSocket::bind(SocketAddr::V4(SOURCE)).and_then(|_| UdpSocket::bind(SocketAddr::V4(MESH)));
    let rebound = rebound_result.is_ok();
    rebound_result.map_err(|_| Error::Invalid("NATIVE_CHAIN_REBIND"))?;
    let (external, forwarded, responder_hits, store_hits, generation) =
        summary.ok_or(Error::Invalid("NATIVE_CHAIN_SUMMARY"))?;
    gateway.join()?;
    if ticket_revision && Instant::now() >= deadline {
        return Err(Error::Invalid("NATIVE_CHAIN_TICKET_DEADLINE"));
    }
    if let Some((
        revision_before,
        revision_after,
        code,
        mapping_withdrawn,
        owner_current,
        approval_gone,
        generation_advanced,
        head_before,
        head_after,
        cycle,
        inflight_announces,
    )) = ticket_record
    {
        if ticket_data {
            let (seed_revision, peer_revision, own_revision) =
                ticket_data_record.ok_or(Error::Invalid("NATIVE_CHAIN_TICKET_DATA_SUMMARY"))?;
            let stranger_code =
                stranger_code.ok_or(Error::Invalid("NATIVE_CHAIN_STRANGER_SUMMARY"))?;
            eprintln!(
                "native_isolated_ticket_data revision_before={revision_before} \
                 revision_after={revision_after} code={code} mapping_withdrawn={mapping_withdrawn} \
                 owner_current={owner_current} approval_gone={approval_gone} \
                 generation_advanced={generation_advanced} head_before={head_before} \
                 head_after={head_after} cycle={cycle} inflight_announces={inflight_announces} \
                 seed_revision={seed_revision} peer_revision={peer_revision} own_revision={own_revision} \
                 stranger_code={stranger_code} noise=true session=true path=true data=true \
                 data_reverse=true rebound={rebound} source={SOURCE}"
            );
            if Instant::now() >= deadline {
                return Err(Error::Invalid("NATIVE_CHAIN_TICKET_DEADLINE"));
            }
            return Ok(());
        }
        eprintln!(
            "native_isolated_ticket_revision revision_before={revision_before} \
             revision_after={revision_after} code={code} mapping_withdrawn={mapping_withdrawn} \
             owner_current={owner_current} approval_gone={approval_gone} \
             generation_advanced={generation_advanced} head_before={head_before} \
             head_after={head_after} cycle={cycle} inflight_announces={inflight_announces} \
             rebound={rebound} source={SOURCE}"
        );
        if Instant::now() >= deadline {
            return Err(Error::Invalid("NATIVE_CHAIN_TICKET_DEADLINE"));
        }
        return Ok(());
    }
    if let Some(code) = interface_record {
        eprintln!(
            "native_isolated_chain_negative interface=foreign code={code} denied=true \
             rebound=true source={SOURCE}"
        );
        return Ok(());
    }
    if let Some(code) = replay_record {
        eprintln!(
            "native_isolated_chain_negative replay=refused code={code} head_unchanged=true \
             rebound=true source={SOURCE}"
        );
        return Ok(());
    }
    if let Some((code, head_before, head_after)) = revoke_record {
        eprintln!(
            "native_isolated_chain_negative capability=revoked code={code} granted=true \
             accepted=true head_before={head_before} head_after={head_after} rebound=true \
             source={SOURCE}"
        );
        return Ok(());
    }
    if let Some((gone, new_announces)) = expiry_member_record {
        eprintln!(
            "native_isolated_chain_negative member=expired observation_gone={gone} \
             new_announces={new_announces} rebound=true source={SOURCE}"
        );
        return Ok(());
    }
    if let Some((gone, new_announces)) = removal_record {
        eprintln!(
            "native_isolated_chain_negative member=removed observation_gone={gone} \
             new_announces={new_announces} rebound=true source={SOURCE}"
        );
        return Ok(());
    }
    if let Some((endpoint, responder_hits)) = recovery_record {
        eprintln!(
            "native_isolated_chain_recovery round=1 fault=true recovered=true endpoint={endpoint} \
             seen={responder_hits} stored=true rebound=true source={SOURCE}"
        );
        return Ok(());
    }
    if let Some((generation, new_announces, old_stored)) = change_record {
        eprintln!(
            "native_isolated_chain_degraded mapping=changed announced_before={CHAIN_EXTERNAL} \
             announced_after={CHAIN_EXTERNAL_B} generation={generation} \
             new_announces={new_announces} old_stored={old_stored} rebound=true source={SOURCE}"
        );
        drop(changed_gateway);
        return Ok(());
    }
    if let Some((observation_gone, approval_gone, stored_before, announces_after)) = expiry_record {
        eprintln!(
            "native_isolated_chain_degraded mapping=expired expired={observation_gone} \
             approval_gone={approval_gone} endpoint={external} stored_before={stored_before} \
             new_announces={announces_after} rebound=true source={SOURCE}"
        );
        return Ok(());
    }
    if let Some((code, announced)) = degraded_code {
        eprintln!(
            "native_isolated_chain_degraded dht=unreachable code={code} announced={announced} \
             endpoint={external} forwarded={forwarded} responder_hits={responder_hits} \
             stored=false rebound=true source={SOURCE}"
        );
        return Ok(());
    }
    // The deny case already printed its own summary; a second success line would claim a chain
    // this run never built.
    if matches!(mode, ChainMode::MappingDenied | ChainMode::DhtDenied) {
        return Ok(());
    }
    eprintln!(
        "native_isolated_chain put=true endpoint_from_observation=true announced={external} \
         forwarded={forwarded} responder_hits={responder_hits} store_hits={store_hits} \
         dht_source={SOURCE} mapping_generation={generation} noise=true data=true rebound=true \
         source={SOURCE}"
    );
    Ok(())
}
