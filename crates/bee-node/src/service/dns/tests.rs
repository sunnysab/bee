use super::*;

const ID: u16 = 0x902d;
const NODE4: Ipv4Addr = Ipv4Addr::new(10, 1, 2, 3);
const NODE6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x1234);
const VIP: ServiceVip = ServiceVip {
    ipv4: Ipv4Addr::new(198, 18, 5, 6),
    ipv6: Ipv6Addr::new(0xfd6e, 0x6d36, 0, 0, 0, 0, 0, 0x0506),
};
const WAIT: Duration = Duration::from_secs(2);

fn example_zone(domain: &str) -> DnsZone {
    let mut zone = DnsZone::new(domain, 42).unwrap();
    zone.insert_node([0xab; 32], Some("Desk"), Some(NODE4), Some(NODE6))
        .unwrap();
    zone.insert_service("Editor", VIP, 8443, 20, 7).unwrap();
    zone
}

fn wire_name(name: &str) -> Vec<u8> {
    let mut wire = Vec::new();
    for label in name
        .trim_end_matches('.')
        .split('.')
        .filter(|label| !label.is_empty())
    {
        wire.push(label.len() as u8);
        wire.extend_from_slice(label.as_bytes());
    }
    wire.push(0);
    wire
}

fn query(name: &str, kind: u16) -> Vec<u8> {
    let mut packet = vec![0; 12];
    packet[..2].copy_from_slice(&ID.to_be_bytes());
    packet[2] = 1; // RD
    packet[5] = 1;
    packet.extend_from_slice(&wire_name(name));
    packet.extend_from_slice(&kind.to_be_bytes());
    packet.extend_from_slice(&IN.to_be_bytes());
    packet
}

fn edns_query(name: &str, kind: u16, size: u16, version: u8, options: &[u8]) -> Vec<u8> {
    let mut packet = query(name, kind);
    packet[11] = 1;
    packet.extend_from_slice(&[0, 0, 41]);
    packet.extend_from_slice(&size.to_be_bytes());
    packet.extend_from_slice(&[0, version, 0x80, 0]); // DO, which is not echoed
    packet.extend_from_slice(&(options.len() as u16).to_be_bytes());
    packet.extend_from_slice(options);
    packet
}

#[derive(Debug, PartialEq, Eq)]
struct Record {
    owner: Vec<u8>,
    kind: u16,
    ttl: u32,
    data: Vec<u8>,
}

#[derive(Debug)]
struct Response {
    flags: u16,
    question: Option<Vec<u8>>,
    answers: Vec<Record>,
    opt: Option<(u16, u32)>,
}

impl Response {
    fn decode(bytes: &[u8]) -> Self {
        let mut cur = Cursor { bytes, pos: 0 };
        assert_eq!(cur.u16(), Some(ID));
        let flags = cur.u16().unwrap();
        assert_eq!(flags & (QR | AA | RA), QR | AA);
        let questions = cur.u16().unwrap();
        let answers = cur.u16().unwrap();
        assert_eq!(cur.u16(), Some(0)); // no authority section
        let additional = cur.u16().unwrap();
        let question = match questions {
            0 => None,
            1 => {
                let start = cur.pos;
                cur.name().unwrap();
                cur.take(4).unwrap();
                Some(bytes[start..cur.pos].to_vec())
            }
            _ => panic!("unexpected question count"),
        };
        let answers = (0..answers)
            .map(|index| {
                if index == 0 {
                    assert_eq!(&bytes[cur.pos..cur.pos + 2], &[0xc0, 0x0c]);
                }
                let owner = cur.name().unwrap().0;
                let kind = cur.u16().unwrap();
                assert_eq!(cur.u16(), Some(IN));
                let ttl = cur.u32().unwrap();
                let len = usize::from(cur.u16().unwrap());
                let data = if kind == CNAME {
                    let end = cur.pos + len;
                    let name = cur.name().unwrap().0;
                    assert_eq!(cur.pos, end);
                    name
                } else {
                    cur.take(len).unwrap().to_vec()
                };
                Record {
                    owner,
                    kind,
                    ttl,
                    data,
                }
            })
            .collect();
        let opt = match additional {
            0 => None,
            1 => {
                assert_eq!(cur.take(3).unwrap(), [0, 0, 41]);
                let size = cur.u16().unwrap();
                let control = cur.u32().unwrap();
                assert_eq!(cur.u16(), Some(0));
                Some((size, control))
            }
            _ => panic!("unexpected additional count"),
        };
        assert!(cur.done());
        Self {
            flags,
            question,
            answers,
            opt,
        }
    }

    fn rcode(&self) -> u16 {
        (self.flags & RCODE)
            | self
                .opt
                .map_or(0, |(_, control)| ((control >> 24) as u16) << 4)
    }

    fn assert_one(&self, kind: u16, ttl: u32, data: &[u8]) {
        assert_eq!(self.rcode(), 0);
        assert_eq!(self.flags & TC, 0);
        assert_eq!(self.answers.len(), 1);
        assert_eq!(self.answers[0].kind, kind);
        assert_eq!(self.answers[0].ttl, ttl);
        assert_eq!(self.answers[0].data, data);
    }
}

fn request(zone: &DnsZone, packet: &[u8]) -> Response {
    Response::decode(&reply(zone, packet, Transport::Udp).unwrap())
}

#[test]
fn validates_configured_labels_and_wire_length() {
    for invalid in ["", ".", "a..b", "bee..", "-a.b", "a-.b", "ß.b", "a_b"] {
        assert!(
            matches!(DnsZone::new(invalid, 30), Err(ZoneError::InvalidLabel)),
            "{invalid}"
        );
    }
    assert!(matches!(
        DnsZone::new(&"a".repeat(64), 30),
        Err(ZoneError::InvalidLabel)
    ));
    assert!(DnsZone::new("bee", 0).is_ok());
    assert!(matches!(
        DnsZone::new("bee", 1 << 31),
        Err(ZoneError::InvalidTtl)
    ));
    let longest = [
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61),
    ]
    .join(".");
    let mut zone = DnsZone::new(&longest, 30).unwrap();
    assert_eq!(request(&zone, &query(&longest, ANY)).rcode(), 0);
    assert_eq!(
        zone.insert_node([0; 32], None, Some(NODE4), None),
        Err(ZoneError::NameTooLong)
    );
    assert_eq!(
        zone.insert_service("x", VIP, 443, 0, 0),
        Err(ZoneError::NameTooLong)
    );
    assert_eq!(
        request(&zone, &query(&format!("{longest}d"), ANY)).rcode(),
        1
    );
    assert!(matches!(
        DnsZone::new(&format!("{longest}d"), 30),
        Err(ZoneError::NameTooLong)
    ));

    let mut message = vec![0; 12];
    message.extend_from_slice(&wire_name(&longest));
    let pos = message.len();
    message.extend_from_slice(b"\x01x\xc0\x0c");
    assert!(
        Cursor {
            bytes: &message,
            pos
        }
        .name()
        .is_none()
    );
}

#[test]
fn authoritative_scope_and_header_semantics() {
    let zone = example_zone("Lab.Bee.");
    for (name, kind, rcode) in [
        ("missing.lab.bee", A, 3),
        ("bee", A, 5),
        ("outside.example", A, 5),
        ("notlab.bee", A, 5),
        (".", A, 5),
        ("111.2.1.10.in-addr.arpa", PTR, 5),
        ("lab.bee", A, 0),
        ("svc.lab.bee", A, 0),
        ("desk.lab.bee", SRV, 0),
        ("desk.lab.bee", 65000, 0),
    ] {
        let packet = query(name, kind);
        let resp = request(&zone, &packet);
        assert_eq!(resp.rcode(), rcode, "{name}");
        assert!(resp.answers.is_empty());
        assert_eq!(resp.flags & RD, RD);
        assert_eq!(resp.question.as_deref(), Some(&packet[12..]));
    }
    // A literal dot inside a wire label is not a label separator.
    let mut packet = query("lab?bee", A);
    packet[16] = b'.';
    assert_eq!(request(&zone, &packet).rcode(), 5);

    let mut packet = query("desk.lab.bee", A);
    *packet.last_mut().unwrap() = 3; // CH, not IN
    assert_eq!(request(&zone, &packet).rcode(), 5);
    for flags in [QR, 0x2800, QR | 0x0800] {
        packet[2..4].copy_from_slice(&flags.to_be_bytes());
        let resp = request(&zone, &packet);
        assert_eq!(resp.rcode(), 4);
        assert_eq!(resp.flags & OPCODE, flags & OPCODE);
        assert!(resp.question.is_none());
    }
}

#[test]
fn compression_reconstructs_nested_suffixes_and_rejects_bad_offsets() {
    let mut message = vec![0; 12];
    message.extend_from_slice(b"\x03Bee\0");
    let start = message.len();
    message.extend_from_slice(b"\x03sVc\xc0\x0c");
    let next = message.len();
    message.extend_from_slice(&[0xc0, start as u8, 0xaa, 0x55]);
    let mut cur = Cursor {
        bytes: &message,
        pos: next,
    };
    assert_eq!(cur.name().unwrap().0, b"\x03sVc\x03Bee\0");
    assert_eq!(cur.u16(), Some(0xaa55));

    for bytes in [
        &b"\xc0\x0c"[..],    // self
        b"\xc0\x0e\xc0\x0c", // forward/back loop
        b"\x01a\xc0\x0c",    // back to a label in this very name
        b"\xc0\x02",         // header
        b"\xff\xff",         // out of bounds
        b"\xc0",             // truncated pointer
        b"\x40\0",           // reserved label format
        b"\x03a",            // truncated label
    ] {
        let mut message = query("x", A);
        message.truncate(12);
        message.extend_from_slice(bytes);
        assert_eq!(request(&DnsZone::default(), &message).rcode(), 1);
    }
    let mut message = vec![0; 12];
    message.extend_from_slice(b"\x06abcd\xc0\x0c"); // overlapping prior label
    let mut cur = Cursor {
        pos: 17,
        bytes: &message,
    };
    assert!(cur.name().is_none());
}

#[test]
fn malformed_packets_do_not_produce_partial_answers() {
    let zone = example_zone("bee");
    let packet = edns_query("desk.bee", A, 1232, 0, &[0, 100, 0, 1, 0xff]);
    for n in 0..packet.len() {
        let response = reply(&zone, &packet[..n], Transport::Udp);
        if n < 2 {
            assert!(response.is_none());
        } else {
            let response = Response::decode(&response.unwrap());
            assert_eq!(response.rcode(), 1, "cut at {n}");
            assert!(response.question.is_none() && response.answers.is_empty());
        }
    }
    for (offset, value) in [(3, Z as u8), (5, 2), (7, 1), (9, 1), (11, 2)] {
        let mut malformed = packet.clone();
        malformed[offset] = value;
        assert_eq!(request(&zone, &malformed).rcode(), 1);
    }
    let mut trailing = query("desk.bee", A);
    trailing.push(0);
    assert_eq!(request(&zone, &trailing).rcode(), 1);
    let malformed_option = edns_query("desk.bee", A, 1232, 0, &[0, 100, 0, 2, 0xff]);
    assert_eq!(request(&zone, &malformed_option).rcode(), 1);
}

#[test]
fn collision_rejection_keeps_the_previous_snapshot_contents() {
    let mut zone = example_zone("bee");
    zone.insert_alias("work", "desk").unwrap();
    zone.insert_alias("office", "work").unwrap();
    request(&zone, &query("work.bee", CNAME)).assert_one(CNAME, 42, &wire_name("desk.bee"));
    let response = request(&zone, &query("office.bee", A));
    assert_eq!(response.answers.len(), 3);
    assert_eq!(
        response.answers.iter().map(|r| r.kind).collect::<Vec<_>>(),
        [CNAME, CNAME, A]
    );
    assert_eq!(
        response
            .answers
            .iter()
            .map(|r| r.owner.clone())
            .collect::<Vec<_>>(),
        [
            wire_name("office.bee"),
            wire_name("work.bee"),
            wire_name("desk.bee")
        ]
    );
    assert_eq!(response.answers[2].data, NODE4.octets());
    let response = request(&zone, &query("work.bee", AAAA));
    assert_eq!(
        response.answers.iter().map(|r| r.kind).collect::<Vec<_>>(),
        [CNAME, AAAA]
    );
    assert_eq!(response.answers[1].data, NODE6.octets());
    assert_eq!(
        zone.insert_alias("desk", "work"),
        Err(ZoneError::AliasCollision)
    );
    let other = Ipv4Addr::new(10, 1, 2, 77);
    assert_eq!(
        zone.insert_node([1; 32], Some("dEsK"), Some(other), None),
        Err(ZoneError::HostCollision)
    );
    assert_eq!(
        zone.insert_node([1; 32], Some("editor"), Some(other), None),
        Err(ZoneError::HostCollision)
    );
    let mut colliding_id = [0xab; 32];
    colliding_id[4] = 1;
    assert_eq!(
        zone.insert_node(colliding_id, None, Some(other), None),
        Err(ZoneError::HostCollision)
    );
    assert_eq!(
        zone.insert_node([1; 32], None, Some(NODE4), None),
        Err(ZoneError::HostCollision)
    );
    assert_eq!(
        zone.insert_service("other", VIP, 443, 0, 0),
        Err(ZoneError::ServiceCollision)
    );
    let new_vip = ServiceVip::from_id(&[0; 16]);
    assert_eq!(
        zone.insert_service("desk", new_vip, 443, 0, 0),
        Err(ZoneError::ServiceCollision)
    );
    assert_eq!(
        zone.insert_service("EdItOr", new_vip, 443, 0, 0),
        Err(ZoneError::ServiceCollision)
    );
    assert_eq!(
        zone.insert_service("other", new_vip, 0, 0, 0),
        Err(ZoneError::InvalidServiceEndpoint)
    );
    request(&zone, &query("desk.bee", A)).assert_one(A, 42, &NODE4.octets());
    request(&zone, &query("editor.svc.bee", A)).assert_one(A, 42, &VIP.ipv4.octets());
    assert_eq!(request(&zone, &query("01010101.bee", A)).rcode(), 3);
    assert_eq!(
        request(&zone, &query("77.2.1.10.in-addr.arpa", PTR)).rcode(),
        5
    );
    assert_eq!(request(&zone, &query("other.svc.bee", A)).rcode(), 3);
    zone.insert_node([1; 32], None, Some(other), None).unwrap();
    request(&zone, &query("77.2.1.10.in-addr.arpa", PTR)).assert_one(
        PTR,
        42,
        &wire_name("0101010101010101.bee"),
    );
}

#[test]
fn enforces_zone_capacity_and_derives_registry_vips() {
    let mut zone = DnsZone::default();
    for n in 0..=MAX_ZONE_HOSTS {
        let mut id = [0; 32];
        id[..4].copy_from_slice(&(n as u32).to_be_bytes());
        let result = zone.insert_node(id, None, Some(Ipv4Addr::from(0x0a00_0000 + n as u32)), None);
        let expected = if n < MAX_ZONE_HOSTS {
            Ok(())
        } else {
            Err(ZoneError::HostLimit)
        };
        assert_eq!(result, expected);
    }
    for n in 0..=MAX_ZONE_SERVICES {
        let mut id = [0; 16];
        id[14..].copy_from_slice(&(n as u16).to_be_bytes());
        let result =
            zone.insert_service(&format!("service-{n}"), ServiceVip::from_id(&id), 443, 0, 0);
        let expected = if n < MAX_ZONE_SERVICES {
            Ok(())
        } else {
            Err(ZoneError::ServiceLimit)
        };
        assert_eq!(result, expected);
    }
    let key = service_namespace_from_name("Editor");
    assert_eq!(
        key,
        [
            0x74, 0xc2, 0xb8, 0x23, 0x36, 0x11, 0x4a, 0x40, 0x65, 0x8f, 0xc1, 0x83, 0x4a, 0x00,
            0x61, 0xf4
        ]
    );
    assert_eq!(key, service_namespace_from_name("editor"));
    assert_ne!(key, service_namespace_from_name("editor-2"));
    let id = service_id([1; 6], &[2; 32], &key);
    assert_eq!(
        derive_service_vip([1; 6], &[2; 32], "editor"),
        ServiceVip {
            ipv4: vip4(&id),
            ipv6: vip6(&id)
        }
    );
}

fn long_zone() -> (DnsZone, String) {
    let domain = [
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(52),
    ]
    .join(".");
    let mut zone = DnsZone::new(&domain, 30).unwrap();
    zone.insert_service("edit", VIP, 443, 0, 0).unwrap();
    (zone, format!("edit.svc.{domain}"))
}

#[test]
fn edns_sizes_truncation_and_version_negotiation() {
    let (zone, name) = long_zone();
    let resp = request(&zone, &query(&name, ANY));
    assert_eq!(resp.rcode(), 0);
    assert_eq!(resp.flags & TC, TC);
    assert!(resp.answers.is_empty());
    assert!(resp.opt.is_none());
    for (size, count) in [(0, 0), (512, 0), (600, 3), (u16::MAX, 3)] {
        let packet = edns_query(&name, ANY, size, 0, &[]);
        let wire = reply(&zone, &packet, Transport::Udp).unwrap();
        assert!(wire.len() <= usize::from(size).clamp(512, 1232));
        let resp = Response::decode(&wire);
        assert_eq!(resp.opt, Some((1232, 0)));
        assert_eq!(resp.rcode(), 0);
        assert_eq!(resp.answers.len(), count);
        assert_eq!(resp.flags & TC != 0, count == 0);
    }
    let resp = request(&zone, &edns_query(&name, ANY, 1232, 1, &[]));
    assert_eq!(resp.rcode(), 16);
    assert_eq!(resp.opt, Some((1232, 0x0100_0000)));
    assert!(resp.answers.is_empty());
}

async fn udp_request(socket: &UdpSocket, packet: &[u8]) -> Response {
    socket.send(packet).await.unwrap();
    let mut buf = [0; MAX_UDP_PAYLOAD + 1];
    let len = timeout(WAIT, socket.recv(&mut buf)).await.unwrap().unwrap();
    assert!(len <= MAX_UDP_PAYLOAD);
    Response::decode(&buf[..len])
}

async fn tcp_request(stream: &TcpStream, packet: &[u8]) -> Response {
    timeout(WAIT, async {
        write_all(stream, &(packet.len() as u16).to_be_bytes())
            .await
            .unwrap();
        write_all(stream, packet).await.unwrap();
        let mut len = [0; 2];
        read_exact(stream, &mut len).await.unwrap();
        let len = usize::from(u16::from_be_bytes(len));
        assert!(len <= MAX_TCP_PAYLOAD);
        let mut response = vec![0; len];
        read_exact(stream, &mut response).await.unwrap();
        Response::decode(&response)
    })
    .await
    .unwrap()
}

async fn bind(zone: DnsZone) -> DnsServer {
    DnsServer::bind("127.0.0.1:0".parse().unwrap(), zone)
        .await
        .unwrap()
}

#[tokio::test]
async fn dynamic_bind_serves_tcp_and_udp_on_the_same_port() {
    let server = bind(example_zone("bee")).await;
    let addr = server.local_addr();
    assert_ne!(addr.port(), 0);

    let packet = query("desk.bee", A);
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp.connect(addr).await.unwrap();
    udp_request(&udp, &packet)
        .await
        .assert_one(A, 42, &NODE4.octets());
    let tcp = TcpStream::connect(addr).await.unwrap();
    tcp_request(&tcp, &packet)
        .await
        .assert_one(A, 42, &NODE4.octets());
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn fixed_bind_rejects_occupied_tcp_or_udp_port() {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let result = DnsServer::bind(addr, example_zone("bee")).await;
    assert!(matches!(result, Err(err) if err.kind() == io::ErrorKind::AddrInUse));
    drop(tcp);

    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp.local_addr().unwrap();
    let result = DnsServer::bind(addr, example_zone("bee")).await;
    assert!(matches!(result, Err(err) if err.kind() == io::ErrorKind::AddrInUse));
}

#[tokio::test]
async fn udp_answers_mesh_names_services_and_reverse_owners() {
    let server = bind(example_zone("Bee")).await;
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp.connect(server.local_addr()).await.unwrap();
    let packet = query("DeSk.bEE", A);
    let resp = udp_request(&udp, &packet).await;
    resp.assert_one(A, 42, &NODE4.octets());
    assert_eq!(resp.question.as_deref(), Some(&packet[12..]));
    let resp = udp_request(&udp, &query("abababab.bee", AAAA)).await;
    resp.assert_one(AAAA, 42, &NODE6.octets());
    let resp = udp_request(&udp, &query("abababababababab.bee", ANY)).await;
    assert_eq!(
        resp.answers.iter().map(|rr| rr.kind).collect::<Vec<_>>(),
        [A, AAAA]
    );

    for name in ["editor.bee", "EDITOR.SVC.bee"] {
        let resp = udp_request(&udp, &query(name, ANY)).await;
        let mut srv = vec![0, 20, 0, 7, 0x20, 0xfb];
        srv.extend_from_slice(&wire_name("editor.svc.bee"));
        assert_eq!(
            resp.answers,
            [
                Record {
                    owner: wire_name(name),
                    kind: A,
                    ttl: 42,
                    data: VIP.ipv4.octets().to_vec()
                },
                Record {
                    owner: wire_name(name),
                    kind: AAAA,
                    ttl: 42,
                    data: VIP.ipv6.octets().to_vec()
                },
                Record {
                    owner: wire_name(name),
                    kind: SRV,
                    ttl: 42,
                    data: srv
                },
            ]
        );
        let srv = udp_request(&udp, &query(name, SRV)).await;
        srv.assert_one(SRV, 42, &resp.answers[2].data);
    }
    for name in [
        "3.2.1.10.in-addr.arpa",
        concat!(
            "4.3.2.1.0.0.0.0.0.0.0.0.0.0.0.0.",
            "0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa"
        ),
    ] {
        let resp = udp_request(&udp, &query(name, PTR)).await;
        resp.assert_one(PTR, 42, &wire_name("desk.bee"));
    }
    assert_eq!(udp_request(&udp, &query("no.bee", A)).await.rcode(), 3);
    assert_eq!(udp_request(&udp, &query("no.example", A)).await.rcode(), 5);
    assert_eq!(
        udp_request(&udp, &packet[..packet.len() - 1]).await.rcode(),
        1
    );
    let mut looped = packet[..12].to_vec();
    looped.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
    assert_eq!(udp_request(&udp, &looped).await.rcode(), 1);
    // A valid 1232-byte EDNS request and the same query beyond the receive cap.
    let mut options = vec![0; MAX_UDP_PAYLOAD - packet.len() - 11];
    let size = (options.len() - 4) as u16;
    options[2..4].copy_from_slice(&size.to_be_bytes());
    let mut maximum = edns_query("DeSk.bEE", A, 1232, 0, &options);
    assert_eq!(maximum.len(), MAX_UDP_PAYLOAD);
    udp_request(&udp, &maximum)
        .await
        .assert_one(A, 42, &NODE4.octets());
    maximum.push(0);
    assert_eq!(udp_request(&udp, &maximum).await.rcode(), 1);
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn tcp_handles_udp_truncation_multiple_frames_and_live_updates() {
    let (zone, name) = long_zone();
    let server = bind(zone).await;
    let handle = server.handle();
    let local = handle.local_addr();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp.connect(local).await.unwrap();
    let packet = query(&name, ANY);
    assert_ne!(udp_request(&udp, &packet).await.flags & TC, 0);

    // A stalled length prefix must not block an unrelated TCP or UDP query.
    let stalled = TcpStream::connect(local).await.unwrap();
    write_all(&stalled, &[0]).await.unwrap();
    let client = TcpStream::connect(local).await.unwrap();
    let resp = tcp_request(&client, &packet).await;
    assert_eq!(resp.flags & TC, 0);
    assert_eq!(resp.answers.len(), 3);
    assert_eq!(
        tcp_request(&client, &packet[..packet.len() - 1])
            .await
            .rcode(),
        1
    );

    handle.update_zone(example_zone("bee"));
    assert_eq!(udp_request(&udp, &packet).await.rcode(), 5);
    let other = query("desk.bee", AAAA);
    udp_request(&udp, &other)
        .await
        .assert_one(AAAA, 42, &NODE6.octets());
    tcp_request(&client, &other)
        .await
        .assert_one(AAAA, 42, &NODE6.octets());

    let oversized = TcpStream::connect(local).await.unwrap();
    write_all(&oversized, &((MAX_TCP_PAYLOAD + 1) as u16).to_be_bytes())
        .await
        .unwrap();
    let mut byte = [0];
    assert_eq!(
        timeout(WAIT, read_exact(&oversized, &mut byte))
            .await
            .unwrap()
            .unwrap_err()
            .kind(),
        io::ErrorKind::UnexpectedEof
    );
    timeout(WAIT, server.shutdown()).await.unwrap().unwrap();
    assert_eq!(
        timeout(WAIT, read_exact(&stalled, &mut byte))
            .await
            .unwrap()
            .unwrap_err()
            .kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert!(TcpStream::connect(local).await.is_err());
    assert!(UdpSocket::bind(local).await.is_ok());
}
