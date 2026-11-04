//! Deterministic UPnP lease negotiation against a fake SOAP responder.
//!
//! The responder is a plain loopback HTTP server that answers only the actions this crate sends
//! (`GetExternalIPAddress`, `AddPortMapping`, `AddAnyPortMapping`) and records the lease every
//! mapping request asked for. No SSDP, real IGD, public address or environment skip is involved.

use std::{collections::HashMap, sync::Mutex};

use igd_next::{AddAnyPortError, RequestError, aio::tokio::Tokio};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

use super::*;
use crate::binding_tests::{
    bound_lo, next_request, pmp_address_response, pmp_map_response, request_guard, stub,
};

const SERVICE_TYPE: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";

/// External port the fake gateway grants, so it cannot be confused with the local one.
const EXTERNAL_PORT: u16 = 40_500;

/// Local port every mapping in this module asks for.
const LOCAL_PORT: u16 = 45_200;

/// The arguments an IGD advertises for the mapping actions.
///
/// `NewLeaseDuration` must be among them: the request would otherwise carry no lease at all.
fn arguments() -> Vec<String> {
    [
        "NewRemoteHost",
        "NewExternalPort",
        "NewProtocol",
        "NewInternalPort",
        "NewInternalClient",
        "NewEnabled",
        "NewPortMappingDescription",
        "NewLeaseDuration",
    ]
    .map(str::to_string)
    .to_vec()
}

/// What the fake gateway answers to a mapping request with a non-zero lease.
#[derive(Debug, Clone, Copy)]
enum Refusal {
    /// `725 OnlyPermanentLeasesSupported`, the answer RouterOS 7.24.4 gives.
    PermanentOnly,
    /// Another refusal, which must never become a permanent retry.
    Unauthorized,
    /// The gateway receives the request but never sends a response.
    Timeout,
    /// Accept mapping requests.
    Success,
    /// Close the connection without an HTTP response.
    Disconnect,
    /// Reject the first random port as occupied, then accept the retry.
    ConflictOnce,
    /// Require the external port to match the internal port on the first request.
    SamePortOnce,
}

/// One mapping request the fake gateway received.
#[derive(Debug, Clone)]
struct Seen {
    action: String,
    /// `NewLeaseDuration` the request asked for.
    lease: Option<u32>,
    ports: Option<(u16, u16)>,
}

// Existing request-sequence assertions check action and lease; port checks are explicit below.
impl PartialEq for Seen {
    fn eq(&self, other: &Self) -> bool {
        self.action == other.action && self.lease == other.lease
    }
}
impl Eq for Seen {}

/// Starts a fake IGD and returns it with the record of the mapping requests it received.
async fn fake_gateway(
    bound: Option<&GatewayBinding>,
    refusal: Refusal,
) -> (upnp::Gateway, Arc<Mutex<Vec<Seen>>>) {
    let (gateway, seen, _) = fake_gateway_with_queries(bound, refusal).await;
    (gateway, seen)
}

async fn fake_gateway_with_queries(
    bound: Option<&GatewayBinding>,
    refusal: Refusal,
) -> (upnp::Gateway, Arc<Mutex<Vec<Seen>>>, Arc<Mutex<usize>>) {
    let addr = bound.map_or(Ipv4Addr::LOCALHOST, |bound| bound.gateway_addr);
    let listener = TcpListener::bind((addr, 0))
        .await
        .expect("the fake gateway binds a loopback address");
    let addr = listener
        .local_addr()
        .expect("the fake gateway has an address");
    let seen: Arc<Mutex<Vec<Seen>>> = Default::default();
    let recorded = seen.clone();
    let queries = Arc::new(Mutex::new(0));
    let recorded_queries = queries.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let recorded = recorded.clone();
            let recorded_queries = recorded_queries.clone();
            tokio::spawn(async move { answer(stream, recorded, recorded_queries, refusal).await });
        }
    });

    let mut control_schema = HashMap::new();
    control_schema.insert("AddPortMapping".to_string(), arguments());
    control_schema.insert("AddAnyPortMapping".to_string(), arguments());
    control_schema.insert(
        "GetGenericPortMappingEntry".to_string(),
        vec!["NewPortMappingIndex".to_string()],
    );
    let gateway = upnp::Gateway {
        addr,
        root_url: "/".to_string(),
        control_url: "/ctl/IPConn".to_string(),
        control_schema_url: "/WANIPCn.xml".to_string(),
        control_schema,
        service_type: SERVICE_TYPE.to_string(),
        provider: Tokio,
        gateway_binding: bound.cloned(),
        request_guard: None,
    };
    (gateway, seen, queries)
}

/// Requests one mapping through the fake gateway, as a bound or unbound client would.
async fn map_with(
    bound: Option<&GatewayBinding>,
    gateway: upnp::Gateway,
    preferred_port: Option<NonZeroU16>,
) -> Result<upnp::Mapping, upnp::Error> {
    let guard = bound.map(|_| request_guard());
    upnp::Mapping::new(
        Protocol::Udp,
        bound.map_or(Ipv4Addr::LOCALHOST, |bound| bound.local_addr),
        NonZeroU16::new(LOCAL_PORT).expect("not zero"),
        Some(gateway),
        preferred_port,
        RequestContext {
            binding: bound,
            guard: guard.as_ref(),
        },
        "pm-test",
    )
    .await
}

/// Answers one HTTP request; the fake gateway speaks only the actions this crate sends.
async fn answer(
    mut stream: TcpStream,
    seen: Arc<Mutex<Vec<Seen>>>,
    queries: Arc<Mutex<usize>>,
    refusal: Refusal,
) {
    let Some(request) = read_request(&mut stream).await else {
        return;
    };
    let action = header(&request.head, "soapaction")
        .and_then(|value| value.rsplit('#').next())
        .map(|action| action.trim_matches('"').to_string())
        .unwrap_or_default();
    if action == "GetGenericPortMappingEntry" {
        *queries.lock().expect("the query record is not poisoned") += 1;
    }
    let lease =
        field(&request.body, "NewLeaseDuration").and_then(|value| value.parse::<u32>().ok());
    let mapping_request = matches!(action.as_str(), "AddPortMapping" | "AddAnyPortMapping");
    let request_number = if mapping_request {
        let mut seen = seen.lock().expect("the record is not poisoned");
        seen.push(Seen {
            action: action.clone(),
            lease,
            ports: field(&request.body, "NewExternalPort")
                .and_then(|value| value.parse().ok())
                .zip(field(&request.body, "NewInternalPort").and_then(|value| value.parse().ok())),
        });
        seen.len()
    } else {
        0
    };
    if mapping_request && matches!(refusal, Refusal::Disconnect) {
        return;
    }
    if matches!(action.as_str(), "AddPortMapping" | "AddAnyPortMapping")
        && matches!(refusal, Refusal::Timeout)
    {
        std::future::pending::<()>().await;
    }
    let (status, body) = match action.as_str() {
        "GetExternalIPAddress" => ok(
            "GetExternalIPAddressResponse",
            "<NewExternalIPAddress>203.0.113.7</NewExternalIPAddress>",
        ),
        "GetGenericPortMappingEntry" => ok(
            "GetGenericPortMappingEntryResponse",
            &format!(
                "<NewRemoteHost></NewRemoteHost><NewExternalPort>{EXTERNAL_PORT}</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>{LOCAL_PORT}</NewInternalPort><NewInternalClient>127.0.0.72</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>pm-test</NewPortMappingDescription><NewLeaseDuration>7200</NewLeaseDuration>"
            ),
        ),
        // a zero lease is exactly what a gateway that demands a permanent one accepts
        "AddPortMapping" | "AddAnyPortMapping" if lease == Some(0) => {
            if action == "AddAnyPortMapping" {
                ok(
                    "AddAnyPortMappingResponse",
                    &format!("<NewReservedPort>{EXTERNAL_PORT}</NewReservedPort>"),
                )
            } else {
                ok("AddPortMappingResponse", "")
            }
        }
        "AddPortMapping" | "AddAnyPortMapping" => match refusal {
            Refusal::PermanentOnly => fault(725, "OnlyPermanentLeasesSupported"),
            Refusal::Unauthorized => fault(606, "Action not authorized"),
            Refusal::Timeout | Refusal::Disconnect => unreachable!("no response"),
            Refusal::ConflictOnce if request_number == 1 => fault(718, "ConflictInMappingEntry"),
            Refusal::SamePortOnce if request_number == 1 => fault(724, "SamePortValuesRequired"),
            Refusal::Success | Refusal::ConflictOnce | Refusal::SamePortOnce => {
                if action == "AddAnyPortMapping" {
                    ok(
                        "AddAnyPortMappingResponse",
                        &format!("<NewReservedPort>{EXTERNAL_PORT}</NewReservedPort>"),
                    )
                } else {
                    ok("AddPortMappingResponse", "")
                }
            }
        },
        _ => fault(401, "Invalid Action"),
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// One HTTP request: the header block and the body its `Content-Length` announces.
struct Request {
    head: String,
    body: String,
}

async fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..read]);
        let Some(end) = buf.windows(4).position(|window| window == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&buf[..end]).into_owned();
        let length = header(&head, "content-length")
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or_default();
        if buf.len() >= end + 4 + length {
            let body = String::from_utf8_lossy(&buf[end + 4..end + 4 + length]).into_owned();
            return Some(Request { head, body });
        }
    }
}

/// Value of one header line, matched case-insensitively.
fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then_some(value.trim())
    })
}

/// Text content of the one element `name` of a SOAP body.
fn field<'a>(body: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let start = body.find(&open)? + open.len();
    let end = body[start..].find(&close)? + start;
    Some(&body[start..end])
}

fn envelope(inner: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?><s:Envelope s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\" xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>{inner}</s:Body></s:Envelope>"
    )
}

fn ok(action: &str, fields: &str) -> (&'static str, String) {
    (
        "200 OK",
        envelope(&format!(
            "<u:{action} xmlns:u=\"{SERVICE_TYPE}\">{fields}</u:{action}>"
        )),
    )
}

fn fault(code: u16, description: &str) -> (&'static str, String) {
    (
        "500 Internal Server Error",
        envelope(&format!(
            "<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\"><errorCode>{code}</errorCode><errorDescription>{description}</errorDescription></UPnPError></detail></s:Fault>"
        )),
    )
}

fn assert_internal_ports(seen: &Mutex<Vec<Seen>>) {
    for request in seen.lock().expect("the record is not poisoned").iter() {
        assert_eq!(
            request.ports.expect("mapping ports are present").1,
            LOCAL_PORT
        );
    }
}

#[cfg(target_os = "linux")]
mod controlled_upnp {
    use super::*;
    use igd_next::aio::controlled::{
        Datagram, Factory, HttpRequest, IoFuture, Protocol as IoProtocol, Purpose,
    };
    use std::{
        io,
        net::SocketAddr,
        sync::atomic::{AtomicBool, AtomicU8, Ordering},
    };
    use tokio::net::UdpSocket;

    #[derive(Debug)]
    struct Socket(UdpSocket);
    impl Datagram for Socket {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            self.0.local_addr()
        }
        fn connect(&self, _: SocketAddr) -> io::Result<()> {
            Err(io::ErrorKind::Unsupported.into())
        }
        fn send<'a>(&'a self, _: &'a [u8]) -> IoFuture<'a, usize> {
            Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
        }
        fn recv<'a>(&'a self, _: &'a mut [u8]) -> IoFuture<'a, usize> {
            Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
        }
        fn send_to<'a>(&'a self, bytes: &'a [u8], target: SocketAddr) -> IoFuture<'a, usize> {
            Box::pin(async move { self.0.send_to(bytes, target).await })
        }
        fn recv_from<'a>(&'a self, bytes: &'a mut [u8]) -> IoFuture<'a, (usize, SocketAddr)> {
            Box::pin(async move {
                let mut data = vec![0; bytes.len() + 1];
                let (n, source) = self.0.recv_from(&mut data).await?;
                if n > bytes.len() {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated SSDP"));
                }
                bytes[..n].copy_from_slice(&data[..n]);
                Ok((n, source))
            })
        }
    }

    /// One request the controlled factory served: purpose, SOAP action (or path), target and the
    /// mapping scope it carried.
    type FactoryEvent = (Purpose, String, SocketAddr, Option<u64>);

    #[derive(Debug)]
    struct IoFactory {
        binding: GatewayBinding,
        events: Mutex<Vec<FactoryEvent>>,
        cleanup_mode: AtomicU8,
        /// 0 mints a scope, 1 reports no anchor, 2 refuses to mint.
        scope_mode: AtomicU8,
        /// Every `expected_external` the service asked a scope for.
        scopes: Mutex<Vec<Option<u16>>>,
        next_scope: Mutex<u64>,
    }
    impl Factory for IoFactory {
        fn http_mapping_scope(
            &self,
            binding: &GatewayBinding,
            expected_external: Option<u16>,
        ) -> io::Result<Option<u64>> {
            assert_eq!(binding, &self.binding);
            self.scopes.lock().unwrap().push(expected_external);
            match self.scope_mode.load(Ordering::SeqCst) {
                1 => Ok(None),
                2 => Err(io::ErrorKind::PermissionDenied.into()),
                _ => {
                    let mut next = self.next_scope.lock().unwrap();
                    *next += 1;
                    Ok(Some(*next))
                }
            }
        }
        fn datagram(
            &self,
            binding: &GatewayBinding,
            protocol: IoProtocol,
            purpose: Purpose,
        ) -> io::Result<Box<dyn Datagram>> {
            assert_eq!(binding, &self.binding);
            assert_eq!(protocol, IoProtocol::UpnpSsdp);
            assert_eq!(purpose, Purpose::Live);
            let socket = std::net::UdpSocket::bind((binding.local_addr, 0))?;
            socket.set_nonblocking(true)?;
            Ok(Box::new(Socket(UdpSocket::from_std(socket)?)))
        }
        fn http<'a>(
            &'a self,
            binding: &'a GatewayBinding,
            purpose: Purpose,
            request: HttpRequest,
            scope: Option<u64>,
        ) -> IoFuture<'a, Vec<u8>> {
            Box::pin(async move {
                assert_eq!(binding, &self.binding);
                let action = request
                    .headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("soapaction"))
                    .map(|(_, value)| {
                        value
                            .trim_matches('"')
                            .rsplit('#')
                            .next()
                            .unwrap_or("")
                            .to_owned()
                    })
                    .unwrap_or_else(|| request.path_and_query.clone());
                self.events
                    .lock()
                    .unwrap()
                    .push((purpose, action, request.target, scope));
                if matches!(purpose, Purpose::Cleanup { .. }) {
                    match self.cleanup_mode.load(Ordering::SeqCst) {
                        1 => return Err(io::ErrorKind::PermissionDenied.into()),
                        2 => return std::future::pending().await,
                        _ => {}
                    }
                }
                let socket = tokio::net::TcpSocket::new_v4()?;
                socket.bind((binding.local_addr, 0).into())?;
                let target = request.target;
                let stream = socket.connect(target).await?;
                assert_eq!(stream.local_addr()?.ip(), binding.local_addr);
                assert_eq!(stream.peer_addr()?, target);
                igd_next::aio::tokio::http_with_io(
                    stream,
                    request,
                    tokio::time::Instant::now() + Duration::from_secs(2),
                )
                .await
            })
        }
    }

    struct Fixture {
        bound: GatewayBinding,
        ssdp: SocketAddr,
        http: SocketAddr,
        factory: Arc<IoFactory>,
        foreign: Arc<AtomicBool>,
        missing: Arc<AtomicBool>,
        /// Answers an ownership scan with a fault the scanner cannot classify.
        unreadable: Arc<AtomicBool>,
        vanished: Arc<AtomicBool>,
        seen: Arc<Mutex<Vec<String>>>,
        tasks: Vec<tokio::task::JoinHandle<()>>,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            for task in &self.tasks {
                task.abort();
            }
        }
    }
    impl Fixture {
        async fn start() -> Self {
            let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 72), Ipv4Addr::new(127, 0, 0, 73));
            let udp = UdpSocket::bind((bound.gateway_addr, 0)).await.unwrap();
            let ssdp = udp.local_addr().unwrap();
            let tcp = TcpListener::bind((bound.gateway_addr, 0)).await.unwrap();
            let http = tcp.local_addr().unwrap();
            let seen = Arc::new(Mutex::new(Vec::new()));
            let foreign = Arc::new(AtomicBool::new(false));
            let missing = Arc::new(AtomicBool::new(false));
            let unreadable = Arc::new(AtomicBool::new(false));
            let vanished = Arc::new(AtomicBool::new(false));
            let udp_task = tokio::spawn(async move {
                let mut buf = [0; 2048];
                while let Ok((_, source)) = udp.recv_from(&mut buf).await {
                    assert_eq!(source.ip(), Ipv4Addr::new(127, 0, 0, 72));
                    let reply =
                        format!("HTTP/1.1 200 OK\r\nLOCATION: http://{http}/root.xml\r\n\r\n");
                    udp.send_to(reply.as_bytes(), source).await.unwrap();
                }
            });
            let observed = seen.clone();
            let foreign_entry = foreign.clone();
            let missing_entry = missing.clone();
            let unreadable_entry = unreadable.clone();
            let vanished_entry = vanished.clone();
            let tcp_task = tokio::spawn(async move {
                while let Ok((mut stream, peer)) = tcp.accept().await {
                    assert_eq!(peer.ip(), Ipv4Addr::new(127, 0, 0, 72));
                    let seen = observed.clone();
                    let foreign = foreign_entry.clone();
                    let missing = missing_entry.clone();
                    let unreadable = unreadable_entry.clone();
                    let vanished = vanished_entry.clone();
                    tokio::spawn(async move {
                        let Some(req) = read_request(&mut stream).await else {
                            return;
                        };
                        let line = req.head.lines().next().unwrap_or("");
                        let (status, body) = if line.starts_with("GET /root.xml ") {
                            (
                                "200 OK",
                                format!(
                                    "<root><device><serviceList><service><serviceType>{SERVICE_TYPE}</serviceType><controlURL>/ctl</controlURL><SCPDURL>/schema.xml</SCPDURL></service></serviceList></device></root>"
                                ),
                            )
                        } else if line.starts_with("GET /schema.xml ") {
                            let actions = [
                                "GetExternalIPAddress",
                                "AddAnyPortMapping",
                                "AddPortMapping",
                                "GetGenericPortMappingEntry",
                                "DeletePortMapping",
                            ];
                            let content = actions.iter().map(|action| {
                                let fields = if *action == "DeletePortMapping" { vec!["NewRemoteHost".into(), "NewExternalPort".into(), "NewProtocol".into()] } else { arguments() };
                                let args = fields.iter().map(|arg| format!("<argument><name>{arg}</name><direction>in</direction></argument>")).collect::<String>();
                                format!("<action><name>{action}</name><argumentList>{args}</argumentList></action>")
                            }).collect::<String>();
                            (
                                "200 OK",
                                format!("<scpd><actionList>{content}</actionList></scpd>"),
                            )
                        } else {
                            let action = header(&req.head, "soapaction")
                                .unwrap_or("")
                                .trim_matches('"')
                                .rsplit('#')
                                .next()
                                .unwrap_or("")
                                .to_owned();
                            seen.lock().unwrap().push(action.clone());
                            match action.as_str() {
                                "GetExternalIPAddress" => ok(
                                    "GetExternalIPAddressResponse",
                                    "<NewExternalIPAddress>203.0.113.7</NewExternalIPAddress>",
                                ),
                                "AddAnyPortMapping" => ok(
                                    "AddAnyPortMappingResponse",
                                    &format!("<NewReservedPort>{EXTERNAL_PORT}</NewReservedPort>"),
                                ),
                                "AddPortMapping" => ok("AddPortMappingResponse", ""),
                                "GetGenericPortMappingEntry" if missing.load(Ordering::SeqCst) => {
                                    fault(713, "SpecifiedArrayIndexInvalid")
                                }
                                "GetGenericPortMappingEntry"
                                    if unreadable.load(Ordering::SeqCst) =>
                                {
                                    fault(501, "ActionFailed")
                                }
                                "GetGenericPortMappingEntry" => {
                                    let desc = if foreign.load(Ordering::SeqCst) {
                                        "foreign"
                                    } else {
                                        "pm-test"
                                    };
                                    ok(
                                        "GetGenericPortMappingEntryResponse",
                                        &format!(
                                            "<NewRemoteHost></NewRemoteHost><NewExternalPort>{EXTERNAL_PORT}</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>{LOCAL_PORT}</NewInternalPort><NewInternalClient>127.0.0.72</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{desc}</NewPortMappingDescription><NewLeaseDuration>7200</NewLeaseDuration>"
                                        ),
                                    )
                                }
                                "DeletePortMapping" if vanished.load(Ordering::SeqCst) => {
                                    fault(714, "NoSuchEntryInArray")
                                }
                                "DeletePortMapping" => ok("DeletePortMappingResponse", ""),
                                _ => fault(401, "Invalid Action"),
                            }
                        };
                        let response = format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(response.as_bytes()).await;
                    });
                }
            });
            let factory = Arc::new(IoFactory {
                binding: bound.clone(),
                events: Mutex::new(Vec::new()),
                cleanup_mode: AtomicU8::new(0),
                scope_mode: AtomicU8::new(0),
                scopes: Mutex::new(Vec::new()),
                next_scope: Mutex::new(0),
            });
            Self {
                bound,
                ssdp,
                http,
                factory,
                foreign,
                missing,
                unreadable,
                vanished,
                seen,
                tasks: vec![udp_task, tcp_task],
            }
        }
        async fn discover(&self, guard: &RequestGuard) -> upnp::Gateway {
            let mut options = igd_next::SearchOptions::default();
            options.bind_addr = (Ipv4Addr::UNSPECIFIED, 0).into();
            options.broadcast_address = self.ssdp;
            options.gateway_binding = Some(self.bound.clone());
            options.request_guard = Some(guard.clone());
            options.timeout = Some(Duration::from_secs(2));
            igd_next::aio::tokio::search_gateway(options).await.unwrap()
        }
        async fn map(
            &self,
            gateway: upnp::Gateway,
            preferred: Option<NonZeroU16>,
            guard: &RequestGuard,
        ) -> Result<upnp::Mapping, upnp::Error> {
            upnp::Mapping::new(
                Protocol::Udp,
                self.bound.local_addr,
                NonZeroU16::new(LOCAL_PORT).unwrap(),
                Some(gateway),
                preferred,
                RequestContext {
                    binding: Some(&self.bound),
                    guard: Some(guard),
                },
                "pm-test",
            )
            .await
        }
    }

    /// Live SOAP actions one attempt sent, in order; discovery requests carry no scope.
    fn attempt_actions(fixture: &Fixture, scope: u64) -> Vec<String> {
        fixture
            .factory
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|(purpose, _, _, event_scope)| {
                *purpose == Purpose::Live && *event_scope == Some(scope)
            })
            .map(|(_, action, _, _)| action.clone())
            .collect()
    }

    /// Add actions the fake gateway received after `from`, which must stay empty without proof.
    fn add_actions_since(fixture: &Fixture, from: usize) -> Vec<String> {
        fixture
            .seen
            .lock()
            .unwrap()
            .iter()
            .skip(from)
            .filter(|action| {
                action.starts_with("AddPortMapping") || action.starts_with("AddAnyPortMapping")
            })
            .cloned()
            .collect()
    }

    #[derive(Debug)]
    struct MissingHttp(Arc<IoFactory>);
    impl Factory for MissingHttp {
        fn datagram(
            &self,
            binding: &GatewayBinding,
            protocol: IoProtocol,
            purpose: Purpose,
        ) -> io::Result<Box<dyn Datagram>> {
            self.0.datagram(binding, protocol, purpose)
        }
    }
    #[derive(Debug)]
    struct MissingDatagram;
    impl Factory for MissingDatagram {
        fn datagram(
            &self,
            _: &GatewayBinding,
            _: IoProtocol,
            _: Purpose,
        ) -> io::Result<Box<dyn Datagram>> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    #[tokio::test]
    async fn controlled_upnp_missing_transport_capability_never_falls_back() {
        let fixture = Fixture::start().await;
        let mut options = igd_next::SearchOptions::default();
        options.broadcast_address = fixture.ssdp;
        options.gateway_binding = Some(fixture.bound.clone());
        options.timeout = Some(Duration::from_secs(2));
        options.request_guard =
            Some(RequestGuard::new(|| Ok(())).with_io(Arc::new(MissingDatagram)));
        let result = igd_next::aio::tokio::search_gateway(options).await;
        assert!(
            matches!(result, Err(igd_next::SearchError::IoError(ref e)) if e.kind() == io::ErrorKind::Unsupported)
        );
        let mut options = igd_next::SearchOptions::default();
        options.broadcast_address = fixture.ssdp;
        options.gateway_binding = Some(fixture.bound.clone());
        options.timeout = Some(Duration::from_secs(2));
        options.request_guard = Some(
            RequestGuard::new(|| Ok(())).with_io(Arc::new(MissingHttp(fixture.factory.clone()))),
        );
        let result = igd_next::aio::tokio::search_gateway(options).await;
        assert!(
            matches!(result, Err(igd_next::SearchError::IoError(ref e)) if e.kind() == io::ErrorKind::Unsupported)
        );
        assert!(fixture.seen.lock().unwrap().is_empty());
        assert!(fixture.factory.events.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn controlled_upnp_discover_map_renew_and_cleanup_after_revocation() {
        let fixture = Fixture::start().await;
        let live = Arc::new(AtomicBool::new(true));
        let active = live.clone();
        let guard = RequestGuard::new(move || {
            if active.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err(io::ErrorKind::PermissionDenied.into())
            }
        })
        .with_io(fixture.factory.clone());
        let gateway = fixture.discover(&guard).await;
        let created = fixture
            .map(gateway, None, &guard)
            .await
            .expect("creation is confirmed");
        let created_scope = created
            .mapping_scope()
            .expect("a controlled mapping carries its scope");
        assert_eq!(*fixture.factory.scopes.lock().unwrap(), vec![None]);
        let mapping = created
            .renew(Some(&fixture.bound), Some(&guard))
            .await
            .unwrap();
        let renewed_scope = mapping
            .mapping_scope()
            .expect("a controlled renewal carries its scope");
        assert_ne!(
            created_scope, renewed_scope,
            "each attempt mints its own scope"
        );
        assert_eq!(
            attempt_actions(&fixture, renewed_scope),
            vec![
                "GetExternalIPAddress",
                "GetGenericPortMappingEntry",
                "AddPortMapping",
                "GetGenericPortMappingEntry",
            ],
            "a renewal proves the anchor, keeps the port and confirms it, never asking for another"
        );
        assert_eq!(
            *fixture.factory.scopes.lock().unwrap(),
            vec![None, Some(EXTERNAL_PORT)],
            "the creation is unanchored and the renewal anchors its external port"
        );
        live.store(false, Ordering::SeqCst);
        mapping.release(Some(&fixture.bound)).await.unwrap();
        let events = fixture.factory.events.lock().unwrap();
        assert!(
            events
                .iter()
                .all(|(_, _, target, _)| *target == fixture.http)
        );
        let cleanup = Purpose::Cleanup {
            internal_port: LOCAL_PORT,
            external_port: EXTERNAL_PORT,
            nonce: None,
        };
        assert_eq!(
            events
                .iter()
                .filter(|(purpose, _, _, _)| *purpose == cleanup)
                .map(|(_, action, _, scope)| (action.as_str(), *scope))
                .collect::<Vec<_>>(),
            vec![
                ("GetGenericPortMappingEntry", Some(renewed_scope)),
                ("DeletePortMapping", Some(renewed_scope)),
            ],
            "cleanup keeps the scope of the mapping it releases"
        );
        assert!(events.iter().any(|(purpose, action, _, scope)| {
            *purpose == Purpose::Live && action == "AddPortMapping" && *scope == Some(renewed_scope)
        }));
        assert!(
            events.iter().any(|(_, action, _, scope)| {
                action == "AddAnyPortMapping" && *scope == Some(created_scope)
            }),
            "the creation sends its own scope"
        );
        assert_eq!(
            fixture.seen.lock().unwrap().last().unwrap(),
            "DeletePortMapping"
        );
    }

    #[tokio::test]
    async fn controlled_upnp_reuse_rejects_changed_context_and_cleanup_refuses_unowned() {
        let fixture = Fixture::start().await;
        let guard = RequestGuard::new(|| Ok(())).with_io(fixture.factory.clone());
        let gateway = fixture.discover(&guard).await;
        let mapping = fixture
            .map(gateway.clone(), None, &guard)
            .await
            .expect("creation is confirmed");
        let other = Arc::new(IoFactory {
            binding: fixture.bound.clone(),
            events: Mutex::new(Vec::new()),
            cleanup_mode: AtomicU8::new(0),
            scope_mode: AtomicU8::new(0),
            scopes: Mutex::new(Vec::new()),
            next_scope: Mutex::new(0),
        });
        let other_guard = RequestGuard::new(|| Ok(())).with_io(other.clone());
        let no_factory = RequestGuard::new(|| Ok(()));
        let changed_binding = bound_lo(fixture.bound.local_addr, Ipv4Addr::new(127, 0, 0, 74));
        let before = fixture.factory.events.lock().unwrap().len();
        for (binding, next) in [
            (Some(&fixture.bound), Some(&other_guard)),
            (Some(&fixture.bound), Some(&no_factory)),
            (Some(&changed_binding), Some(&guard)),
        ] {
            assert!(matches!(
                mapping.renew(binding, next).await,
                Err(upnp::Error::BindingMismatch { .. })
            ));
            let result = upnp::Mapping::new(
                Protocol::Udp,
                fixture.bound.local_addr,
                NonZeroU16::new(LOCAL_PORT).unwrap(),
                Some(gateway.clone()),
                None,
                RequestContext {
                    binding,
                    guard: next,
                },
                "pm-test",
            )
            .await;
            assert!(matches!(result, Err(upnp::Error::BindingMismatch { .. })));
        }
        assert_eq!(fixture.factory.events.lock().unwrap().len(), before);
        assert!(other.events.lock().unwrap().is_empty());
        assert!(matches!(
            mapping.clone().release(Some(&changed_binding)).await,
            Err(upnp::Error::BindingMismatch { .. })
        ));
        fixture.foreign.store(true, Ordering::SeqCst);
        assert!(matches!(
            mapping.clone().release(Some(&fixture.bound)).await,
            Err(upnp::Error::NotOwned { .. })
        ));
        fixture.foreign.store(false, Ordering::SeqCst);
        fixture.missing.store(true, Ordering::SeqCst);
        mapping.clone().release(Some(&fixture.bound)).await.unwrap();
        fixture.missing.store(false, Ordering::SeqCst);
        fixture.factory.cleanup_mode.store(1, Ordering::SeqCst);
        assert!(matches!(
            mapping.clone().release(Some(&fixture.bound)).await,
            Err(upnp::Error::OwnershipUnknown { .. })
        ));
        fixture.factory.cleanup_mode.store(2, Ordering::SeqCst);
        assert!(matches!(
            mapping.release(Some(&fixture.bound)).await,
            Err(upnp::Error::OwnershipUnknown { .. })
        ));
        assert!(
            !fixture
                .seen
                .lock()
                .unwrap()
                .iter()
                .any(|action| action == "DeletePortMapping")
        );
    }

    /// A creation the gateway accepts but never confirms must not become a mapping.
    #[tokio::test]
    async fn controlled_upnp_creation_needs_a_postscan() {
        for foreign_entry in [true, false] {
            let fixture = Fixture::start().await;
            let guard = RequestGuard::new(|| Ok(())).with_io(fixture.factory.clone());
            let gateway = fixture.discover(&guard).await;
            fixture.foreign.store(foreign_entry, Ordering::SeqCst);
            fixture.missing.store(!foreign_entry, Ordering::SeqCst);
            let err = fixture
                .map(gateway, None, &guard)
                .await
                .expect_err("an unconfirmed entry never becomes a mapping");
            assert!(
                matches!(err, upnp::Error::NotOwned { .. }),
                "a free or foreign entry is not ours: {err:?}"
            );
            assert!(
                fixture
                    .seen
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|action| action == "AddAnyPortMapping"),
                "the Add was sent; only the grant is unproven"
            );
        }
    }

    /// Without an anchor a renewal fails closed instead of moving to another port.
    #[tokio::test]
    async fn controlled_upnp_missing_anchor_fails_without_migrating() {
        let fixture = Fixture::start().await;
        let guard = RequestGuard::new(|| Ok(())).with_io(fixture.factory.clone());
        let gateway = fixture.discover(&guard).await;
        let mapping = fixture
            .map(gateway, None, &guard)
            .await
            .expect("creation is confirmed");
        fixture.factory.scope_mode.store(1, Ordering::SeqCst);
        let seen_before = fixture.seen.lock().unwrap().len();
        let events_before = fixture.factory.events.lock().unwrap().len();
        let err = mapping
            .renew(Some(&fixture.bound), Some(&guard))
            .await
            .expect_err("a lost anchor ends the attempt");
        assert!(
            matches!(err, upnp::Error::NoConfirmedAnchor { .. }),
            "{err:?}"
        );
        assert_eq!(
            fixture.seen.lock().unwrap().len(),
            seen_before,
            "no Add and no scan are sent without a scope"
        );
        assert_eq!(
            fixture.factory.events.lock().unwrap().len(),
            events_before,
            "the refusal happens before any request"
        );
    }

    /// An unanchored creation without a minted scope is a missing scope, not a lost anchor.
    #[tokio::test]
    async fn controlled_upnp_unminted_creation_fails_closed() {
        let fixture = Fixture::start().await;
        let guard = RequestGuard::new(|| Ok(())).with_io(fixture.factory.clone());
        let gateway = fixture.discover(&guard).await;
        fixture.factory.scope_mode.store(1, Ordering::SeqCst);
        let err = fixture
            .map(gateway, None, &guard)
            .await
            .expect_err("an attempt without a scope must not fall back");
        assert!(
            matches!(err, upnp::Error::MissingHttpScope { .. }),
            "{err:?}"
        );
        assert!(fixture.seen.lock().unwrap().is_empty());
    }

    /// A refused scope is a permission failure, not a missing anchor.
    #[tokio::test]
    async fn controlled_upnp_scope_refusal_propagates_without_io() {
        let fixture = Fixture::start().await;
        let guard = RequestGuard::new(|| Ok(())).with_io(fixture.factory.clone());
        let gateway = fixture.discover(&guard).await;
        fixture.factory.scope_mode.store(2, Ordering::SeqCst);
        let err = fixture
            .map(gateway, None, &guard)
            .await
            .expect_err("a refused scope is not read as no anchor");
        assert!(
            matches!(err, upnp::Error::Io { ref source, .. } if source.kind() == io::ErrorKind::PermissionDenied),
            "{err:?}"
        );
        assert!(fixture.seen.lock().unwrap().is_empty());
    }

    /// Deleting an entry that vanished between the scan and the delete is the wanted outcome.
    #[tokio::test]
    async fn controlled_upnp_delete_of_a_vanished_entry_is_success() {
        let fixture = Fixture::start().await;
        let guard = RequestGuard::new(|| Ok(())).with_io(fixture.factory.clone());
        let gateway = fixture.discover(&guard).await;
        let mapping = fixture
            .map(gateway, None, &guard)
            .await
            .expect("creation is confirmed");
        fixture.vanished.store(true, Ordering::SeqCst);
        mapping
            .release(Some(&fixture.bound))
            .await
            .expect("a vanished entry is already gone");
        assert_eq!(
            fixture.seen.lock().unwrap().last().unwrap(),
            "DeletePortMapping"
        );
    }

    /// A controlled rebuild on its anchored port keeps that port and proves it in order.
    #[tokio::test]
    async fn controlled_upnp_preferred_rebuild_keeps_the_port_in_order() {
        let fixture = Fixture::start().await;
        let guard = RequestGuard::new(|| Ok(())).with_io(fixture.factory.clone());
        let gateway = fixture.discover(&guard).await;
        let mapping = fixture
            .map(
                gateway,
                Some(NonZeroU16::new(EXTERNAL_PORT).unwrap()),
                &guard,
            )
            .await
            .expect("the anchored port is reused");
        assert_eq!(mapping.external().1.get(), EXTERNAL_PORT);
        let scope = mapping
            .mapping_scope()
            .expect("a controlled mapping carries its scope");
        assert_eq!(
            *fixture.factory.scopes.lock().unwrap(),
            vec![Some(EXTERNAL_PORT)],
            "the rebuild is minted with its expected external port, not unanchored"
        );
        assert_eq!(
            attempt_actions(&fixture, scope),
            vec![
                "GetExternalIPAddress",
                "GetGenericPortMappingEntry",
                "AddPortMapping",
                "GetGenericPortMappingEntry",
            ],
            "a rebuild keeps its port instead of falling back to a random one"
        );
    }

    /// A controlled rebuild that cannot prove its port fails without asking for another one.
    #[tokio::test]
    async fn controlled_upnp_preferred_rebuild_refuses_unproven_ports() {
        for (foreign_entry, missing_scan, unreadable_scan) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            let fixture = Fixture::start().await;
            let guard = RequestGuard::new(|| Ok(())).with_io(fixture.factory.clone());
            let gateway = fixture.discover(&guard).await;
            fixture.foreign.store(foreign_entry, Ordering::SeqCst);
            fixture.missing.store(missing_scan, Ordering::SeqCst);
            fixture.unreadable.store(unreadable_scan, Ordering::SeqCst);
            let err = fixture
                .map(
                    gateway,
                    Some(NonZeroU16::new(EXTERNAL_PORT).unwrap()),
                    &guard,
                )
                .await
                .expect_err("an unproven port is never taken");
            match (foreign_entry, missing_scan) {
                (true, _) | (_, true) => assert!(
                    matches!(err, upnp::Error::NotOwned { .. }),
                    "a foreign or missing entry is not ours: {err:?}"
                ),
                _ => assert!(
                    matches!(err, upnp::Error::OwnershipUnknown { .. }),
                    "an unreadable table is not proof either: {err:?}"
                ),
            }
            assert!(
                add_actions_since(&fixture, 0).is_empty(),
                "no Add is sent before the port is proven ours"
            );
            assert_eq!(
                *fixture.factory.scopes.lock().unwrap(),
                vec![Some(EXTERNAL_PORT)],
                "the refused rebuild is still minted with its expected port"
            );
        }
    }

    /// A renewal whose prescan cannot prove ownership sends no Add at all.
    #[tokio::test]
    async fn controlled_upnp_renewal_prescan_refusal_sends_no_add() {
        for (foreign_entry, missing_scan, unreadable_scan) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            let fixture = Fixture::start().await;
            let guard = RequestGuard::new(|| Ok(())).with_io(fixture.factory.clone());
            let gateway = fixture.discover(&guard).await;
            let mapping = fixture
                .map(gateway, None, &guard)
                .await
                .expect("creation is confirmed");
            fixture.foreign.store(foreign_entry, Ordering::SeqCst);
            fixture.missing.store(missing_scan, Ordering::SeqCst);
            fixture.unreadable.store(unreadable_scan, Ordering::SeqCst);
            let seen_before = fixture.seen.lock().unwrap().len();
            let err = mapping
                .renew(Some(&fixture.bound), Some(&guard))
                .await
                .expect_err("an unproven renewal keeps the port and fails");
            match (foreign_entry, missing_scan) {
                (true, _) | (_, true) => assert!(
                    matches!(err, upnp::Error::NotOwned { .. }),
                    "a foreign or missing entry is not ours: {err:?}"
                ),
                _ => assert!(
                    matches!(err, upnp::Error::OwnershipUnknown { .. }),
                    "an unreadable table is not proof either: {err:?}"
                ),
            }
            assert!(
                add_actions_since(&fixture, seen_before).is_empty(),
                "a renewal sends no Add when the prescan is not ours"
            );
            assert_eq!(
                fixture.factory.scopes.lock().unwrap().last().copied(),
                Some(Some(EXTERNAL_PORT)),
                "the renewal was minted with the port it must keep"
            );
        }
    }

    /// ADR §10-9: an expired grant rebuilds through `Mapping::new(preferred)` on the same port.
    #[tokio::test]
    async fn controlled_upnp_expired_grant_rebuilds_on_the_same_port() {
        let fixture = Fixture::start().await;
        let guard = RequestGuard::new(|| Ok(())).with_io(fixture.factory.clone());
        let gateway = fixture.discover(&guard).await;
        let (_tx, rx) = mpsc::channel(1);
        let (mut service, _, mut info) = Service::new(
            Config {
                enable_upnp: true,
                enable_pcp: false,
                enable_nat_pmp: false,
                protocol: Protocol::Udp,
            },
            Some(Arc::new(fixture.bound.clone())),
            rx,
            None,
            None,
            Default::default(),
        );
        service.io_factory = Some(fixture.factory.clone());
        // The service picks its own tag, while this fake table holds the description used here.
        service.description = "pm-test".to_string();
        service.binding_tx.send_modify(|state| state.valid = true);
        service.local_port = NonZeroU16::new(LOCAL_PORT);
        service.full_probe.last_upnp_gateway_addr = Some((gateway.clone(), Instant::now()));
        let first = fixture
            .map(gateway, None, &guard)
            .await
            .expect("the first grant is confirmed");
        let first_scope = first.mapping_scope().expect("a grant carries its scope");
        let _ = service
            .current_mapping
            .update(Some(mapping::Mapping::Upnp(first)));
        let (ip, port) = service
            .current_mapping
            .external()
            .expect("the grant is installed");
        assert_eq!(port.get(), EXTERNAL_PORT);

        // The real `CurrentMapping` deadline reports the expiry; the service then rebuilds with the
        // old tuple, exactly as `run` does before calling `get_mapping`.
        service.current_mapping.ready_deadline(true);
        assert!(matches!(
            service.current_mapping.next().await,
            Some(current_mapping::Event::Expired { external_ip, external_port })
                if external_ip == ip && external_port == port
        ));
        service.publish_info(None);
        service.get_mapping(Some((ip, port)));
        let task = service.mapping_task.take().expect("a rebuild task starts");
        service.on_mapping_result(task.await).await;

        let published = info
            .borrow_and_update()
            .clone()
            .expect("the rebuild is published");
        assert_eq!(
            published.external,
            SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 7), EXTERNAL_PORT),
            "the rebuild keeps the granted external port"
        );
        let scope = service
            .snapshot_tx
            .borrow()
            .mapping_scope
            .expect("the rebuilt mapping carries its scope");
        assert_ne!(scope, first_scope, "the rebuild is a new attempt");
        assert_eq!(
            *fixture.factory.scopes.lock().unwrap(),
            vec![None, Some(EXTERNAL_PORT)],
            "the rebuild is minted with the old external port"
        );
        assert_eq!(
            attempt_actions(&fixture, scope),
            vec![
                "GetExternalIPAddress",
                "GetGenericPortMappingEntry",
                "AddPortMapping",
                "GetGenericPortMappingEntry",
            ],
            "the rebuild proves and keeps the port instead of asking for another"
        );
        service.shutdown().await;
    }
}

/// A bounded lease that the gateway refuses must stay a failure: no permanent request is made.
#[tokio::test]
async fn a_refused_bounded_lease_fails_once() {
    let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 61), Ipv4Addr::new(127, 0, 0, 62));
    let (gateway, seen) = fake_gateway(Some(&bound), Refusal::PermanentOnly).await;

    let err = map_with(Some(&bound), gateway, None)
        .await
        .expect_err("a bounded lease stays a failure");
    assert!(
        matches!(
            &err,
            upnp::Error::AddAnyPort {
                source: AddAnyPortError::RequestError(RequestError::ErrorCode(725, _)),
                ..
            }
        ),
        "the gateway's 725 refusal is kept as the cause: {err:?}"
    );
    assert_eq!(
        *seen.lock().expect("the record is not poisoned"),
        vec![Seen {
            action: "AddAnyPortMapping".to_string(),
            lease: Some(60),
            ports: None,
        }],
        "the default attempts the bounded lease exactly once"
    );
    assert_internal_ports(&seen);
}

/// A preferred port refusal falls back only to another bounded request.
#[tokio::test]
async fn a_preferred_port_refusal_never_asks_for_a_permanent_lease() {
    let (gateway, seen) = fake_gateway(None, Refusal::PermanentOnly).await;
    let preferred = NonZeroU16::new(40_600).expect("not zero");
    let err = map_with(None, gateway, Some(preferred))
        .await
        .expect_err("725 remains a failure");
    assert!(matches!(
        &err,
        upnp::Error::AddAnyPort {
            source: AddAnyPortError::RequestError(RequestError::ErrorCode(725, _)),
            ..
        }
    ));
    assert_eq!(
        *seen.lock().expect("the record is not poisoned"),
        vec![
            Seen {
                action: "AddPortMapping".to_string(),
                lease: Some(60),
                ports: None,
            },
            Seen {
                action: "AddAnyPortMapping".to_string(),
                lease: Some(60),
                ports: None,
            },
        ]
    );
    assert_internal_ports(&seen);
    assert_eq!(
        seen.lock().unwrap()[0].ports,
        Some((preferred.get(), LOCAL_PORT))
    );
}

/// Other refusals also remain failures.
#[tokio::test]
async fn another_refusal_never_asks_for_a_permanent_lease() {
    let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 67), Ipv4Addr::new(127, 0, 0, 68));
    let (gateway, seen) = fake_gateway(Some(&bound), Refusal::Unauthorized).await;

    let err = map_with(Some(&bound), gateway, None)
        .await
        .expect_err("a refusal other than 725 does not trigger the fallback");
    assert!(
        matches!(
            &err,
            upnp::Error::AddAnyPort {
                source: AddAnyPortError::ActionNotAuthorized,
                ..
            }
        ),
        "the authorization failure is what the caller sees: {err:?}"
    );
    assert_eq!(
        *seen.lock().expect("the record is not poisoned"),
        vec![Seen {
            action: "AddAnyPortMapping".to_string(),
            lease: Some(60),
            ports: None,
        }],
        "no request asks for a zero lease"
    );
    assert_internal_ports(&seen);
}

/// A lost response must not trigger a permanent request.
#[tokio::test]
async fn a_lost_mapping_response_never_switches_to_a_permanent_lease() {
    let (gateway, seen) = fake_gateway(None, Refusal::Timeout).await;
    let result =
        tokio::time::timeout(Duration::from_millis(200), map_with(None, gateway, None)).await;
    assert!(result.is_err(), "the fake gateway holds the response");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        *seen.lock().expect("the record is not poisoned"),
        vec![Seen {
            action: "AddAnyPortMapping".to_string(),
            lease: Some(60),
            ports: None,
        }]
    );
    assert_internal_ports(&seen);
}

/// Creation and the real renewal path both request bounded leases.
#[tokio::test]
async fn a_successful_mapping_renews_with_a_bounded_lease() {
    let (gateway, seen) = fake_gateway(None, Refusal::Success).await;
    let mapping = map_with(None, gateway, None)
        .await
        .expect("creation succeeds");
    assert_eq!(mapping.external().1.get(), EXTERNAL_PORT);
    let renewed = mapping.renew(None, None).await.expect("renewal succeeds");
    assert_eq!(renewed.external(), mapping.external());
    assert_eq!(
        *seen.lock().expect("the record is not poisoned"),
        vec![
            Seen {
                action: "AddAnyPortMapping".to_string(),
                lease: Some(60),
                ports: None,
            },
            Seen {
                action: "AddPortMapping".to_string(),
                lease: Some(60),
                ports: None,
            },
        ]
    );
    assert_internal_ports(&seen);
    assert_eq!(
        seen.lock().unwrap()[1].ports,
        Some((EXTERNAL_PORT, LOCAL_PORT))
    );
}

/// A gateway without AddAnyPortMapping retries a conflict with a bounded lease.
#[tokio::test]
async fn a_random_port_conflict_retries_with_a_bounded_lease() {
    let (mut gateway, seen) = fake_gateway(None, Refusal::ConflictOnce).await;
    gateway.control_schema.remove("AddAnyPortMapping");
    let mapping = map_with(None, gateway, None)
        .await
        .expect("the retry succeeds");
    assert_eq!(
        *seen.lock().expect("the record is not poisoned"),
        vec![
            Seen {
                action: "AddPortMapping".to_string(),
                lease: Some(60),
                ports: None,
            },
            Seen {
                action: "AddPortMapping".to_string(),
                lease: Some(60),
                ports: None,
            },
        ]
    );
    let requests = seen.lock().expect("the record is not poisoned");
    assert!(requests.iter().all(|request| {
        request
            .ports
            .is_some_and(|(_, internal)| internal == LOCAL_PORT)
    }));
    assert_eq!(mapping.external().1.get(), requests[1].ports.unwrap().0);
}

/// A same-port requirement falls back to the local port with a bounded lease.
#[tokio::test]
async fn a_same_port_requirement_retries_with_a_bounded_lease() {
    let (mut gateway, seen) = fake_gateway(None, Refusal::SamePortOnce).await;
    gateway.control_schema.remove("AddAnyPortMapping");
    let mapping = map_with(None, gateway, None)
        .await
        .expect("the same-port fallback succeeds");
    assert_eq!(mapping.external().1.get(), LOCAL_PORT);
    assert_eq!(
        *seen.lock().expect("the record is not poisoned"),
        vec![
            Seen {
                action: "AddPortMapping".to_string(),
                lease: Some(60),
                ports: None,
            },
            Seen {
                action: "AddPortMapping".to_string(),
                lease: Some(60),
                ports: None,
            },
        ]
    );
    let requests = seen.lock().expect("the record is not poisoned");
    assert!(requests.iter().all(|request| {
        request
            .ports
            .is_some_and(|(_, internal)| internal == LOCAL_PORT)
    }));
    assert_eq!(requests[1].ports, Some((LOCAL_PORT, LOCAL_PORT)));
}

/// Missing lease arguments must stop the actual action before any mapping request.
#[tokio::test]
async fn missing_lease_schema_blocks_creation() {
    for (action, preferred, remove_any) in [
        ("AddPortMapping", Some(40_600), false),
        ("AddAnyPortMapping", None, false),
        ("AddPortMapping", None, true),
    ] {
        let (mut gateway, seen) = fake_gateway(None, Refusal::Success).await;
        if remove_any {
            gateway.control_schema.remove("AddAnyPortMapping");
        }
        gateway
            .control_schema
            .get_mut(action)
            .unwrap()
            .retain(|arg| arg != "NewLeaseDuration");
        let err = map_with(None, gateway, preferred.and_then(NonZeroU16::new))
            .await
            .expect_err("an action without a lease is unsafe");
        assert!(matches!(err, upnp::Error::MissingLeaseDuration { .. }));
        assert!(seen.lock().unwrap().is_empty());
    }
}

/// Missing lease metadata also blocks renewal and bound ownership paths.
#[tokio::test]
async fn missing_lease_schema_blocks_renewal_and_bound_ownership() {
    for bound_client in [false, true] {
        let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 72), Ipv4Addr::new(127, 0, 0, 73));
        let binding = bound_client.then_some(&bound);
        let (mut gateway, seen, queries) =
            fake_gateway_with_queries(binding, Refusal::Success).await;
        gateway
            .control_schema
            .get_mut("AddPortMapping")
            .unwrap()
            .retain(|arg| arg != "NewLeaseDuration");
        let mapping = map_with(binding, gateway.clone(), None).await.unwrap();
        assert_internal_ports(&seen);
        let guard = binding.map(|_| request_guard());
        let queries_before_renewal = *queries.lock().unwrap();
        let err = mapping.renew(binding, guard.as_ref()).await.unwrap_err();
        assert!(
            matches!(err, upnp::Error::MissingLeaseDuration { .. }),
            "{err:?}"
        );
        assert_eq!(seen.lock().unwrap().len(), 1, "renewal creates no mapping");

        if bound_client {
            let queries_after_renewal = *queries.lock().unwrap();
            assert!(
                queries_after_renewal > queries_before_renewal,
                "renewal checks ownership"
            );
            let err = map_with(binding, gateway, NonZeroU16::new(EXTERNAL_PORT))
                .await
                .unwrap_err();
            assert!(
                matches!(err, upnp::Error::MissingLeaseDuration { .. }),
                "{err:?}"
            );
            assert!(
                *queries.lock().unwrap() > queries_after_renewal,
                "preferred creation checks ownership"
            );
            assert_eq!(
                seen.lock().unwrap().len(),
                1,
                "owned preferred port creates no mapping"
            );
        }
    }
}

/// An unused action's schema does not block a safe creation.
#[tokio::test]
async fn only_the_selected_action_requires_a_lease_schema() {
    let (mut gateway, seen) = fake_gateway(None, Refusal::Success).await;
    gateway
        .control_schema
        .get_mut("AddAnyPortMapping")
        .unwrap()
        .retain(|arg| arg != "NewLeaseDuration");
    map_with(None, gateway, NonZeroU16::new(40_600))
        .await
        .unwrap();
    let requests = seen.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].action, "AddPortMapping");
    assert_eq!(requests[0].lease, Some(60));
    assert_eq!(requests[0].ports, Some((40_600, LOCAL_PORT)));
}

/// A safe preferred request may fail, but its fallback must be checked independently.
#[tokio::test]
async fn preferred_failure_does_not_bypass_fallback_schema() {
    let (mut gateway, seen) = fake_gateway(None, Refusal::PermanentOnly).await;
    gateway
        .control_schema
        .get_mut("AddAnyPortMapping")
        .unwrap()
        .retain(|arg| arg != "NewLeaseDuration");
    let err = map_with(None, gateway, NonZeroU16::new(40_600))
        .await
        .unwrap_err();
    assert!(matches!(err, upnp::Error::MissingLeaseDuration { .. }));
    let requests = seen.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].action, "AddPortMapping");
    assert_eq!(requests[0].lease, Some(60));
    assert_eq!(requests[0].ports, Some((40_600, LOCAL_PORT)));
}

/// A transport failure returned to the caller never triggers a zero-lease retry.
#[tokio::test]
async fn disconnected_gateway_never_asks_for_a_permanent_lease() {
    let (gateway, seen) = fake_gateway(None, Refusal::Disconnect).await;
    map_with(None, gateway, None)
        .await
        .expect_err("the connection is closed");
    let requests = seen.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].action, "AddAnyPortMapping");
    assert_eq!(requests[0].lease, Some(60));
    assert_eq!(requests[0].ports.unwrap().1, LOCAL_PORT);
}

/// NAT-PMP keeps asking for a real lifetime.
#[tokio::test]
async fn a_nat_pmp_mapping_never_asks_for_a_permanent_lease() {
    let gateway = Ipv4Addr::new(127, 0, 0, 69);
    let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 70), gateway);
    let server = stub(gateway).await;
    let (_tx, rx) = mpsc::channel(1);
    let (mut service, _, _) = Service::new(
        Config {
            enable_upnp: false,
            enable_pcp: false,
            enable_nat_pmp: true,
            protocol: Protocol::Udp,
        },
        Some(Arc::new(bound)),
        rx,
        None,
        None,
        Default::default(),
    );
    service.binding_tx.send_modify(|state| state.valid = true);
    service.local_port = NonZeroU16::new(LOCAL_PORT);

    // discovery asks for the public address first
    service.get_mapping(None);
    let mut buffer = [0u8; 32];
    let (probe, waiters) = service.probing_task.take().expect("one discovery task");
    let (length, peer) = next_request(&server, &mut buffer).await;
    assert_eq!(
        &buffer[..length],
        &[0, 0],
        "a NAT-PMP external address request"
    );
    server
        .send_to(&pmp_address_response(Ipv4Addr::new(203, 0, 113, 7)), peer)
        .await
        .expect("the stub answers");
    service.on_probe_result(Ok(probe.await.expect("discovery ends")), waiters);

    // the map request keeps its bounded lifetime
    let task = service.mapping_task.take().expect("one mapping task");
    let (length, peer) = next_request(&server, &mut buffer).await;
    assert_eq!(length, 12, "a NAT-PMP map request");
    assert_eq!(buffer[1], 1, "a UDP map request");
    let lifetime = u32::from_be_bytes(buffer[8..12].try_into().expect("four bytes"));
    assert!(lifetime > 0, "NAT-PMP never asks for a zero lifetime");
    server
        .send_to(&pmp_map_response(LOCAL_PORT, EXTERNAL_PORT, 6), peer)
        .await
        .expect("the stub answers");
    let (_, peer) = next_request(&server, &mut buffer).await;
    server
        .send_to(&pmp_address_response(Ipv4Addr::new(203, 0, 113, 7)), peer)
        .await
        .expect("the stub answers");
    service.on_mapping_result(task.await).await;

    let info = service
        .info_tx
        .borrow()
        .clone()
        .expect("a published mapping");
    assert_eq!(info.protocol, MappingProtocol::NatPmp);
    assert_eq!(
        info.lease,
        Some(Duration::from_secs(6)),
        "the server's real lease, not a permanent entry"
    );
    assert!(
        server.try_recv_from(&mut buffer).is_err(),
        "no permanent retry follows"
    );
    service.shutdown().await;
}
