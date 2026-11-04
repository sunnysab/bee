//! Regression tests for trusted IPv4 gateway bindings.
//!
//! Everything runs on loopback with ephemeral ports, bounded timeouts and stubs that are torn down
//! when the test ends.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;

use crate::common::options::GatewayBinding;
use crate::{GatewayIpVersion, SearchError, SearchOptions};

use super::search_gateway;

/// Address the stub gateway reports as its external address.
const EXTERNAL_IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);

/// Service description of the stub, just enough for `parse_schemas`.
const SCPD: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<scpd xmlns="urn:schemas-upnp-org:service-1-0">
<specVersion><major>1</major><minor>0</minor></specVersion>
<actionList>
<action>
<name>GetExternalIPAddress</name>
<argumentList>
<argument><name>NewExternalIPAddress</name><direction>out</direction><relatedStateVariable>ExternalIPAddress</relatedStateVariable></argument>
</argumentList>
</action>
</actionList>
<serviceStateTable></serviceStateTable>
</scpd>"#;

fn soap_response() -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
<s:Body>
<u:GetExternalIPAddressResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">
<NewExternalIPAddress>{}</NewExternalIPAddress>
</u:GetExternalIPAddressResponse>
</s:Body>
</s:Envelope>"#,
        EXTERNAL_IP
    )
}

fn device_description(control_url: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
<specVersion><major>1</major><minor>0</minor></specVersion>
<device>
<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<friendlyName>binding stub</friendlyName>
<manufacturer>stub</manufacturer>
<modelName>stub</modelName>
<serviceList>
<service>
<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
<serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>
<controlURL>{control_url}</controlURL>
<eventSubURL>/evt</eventSubURL>
<SCPDURL>/wan.xml</SCPDURL>
</service>
</serviceList>
</device>
</root>"#
    )
}

fn ssdp_reply(location: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\n\
         CACHE-CONTROL: max-age=120\r\n\
         EXT:\r\n\
         LOCATION: {location}\r\n\
         SERVER: Linux/1.0 UPnP/1.1 binding-stub/1.0\r\n\
         ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
         USN: uuid:binding-stub::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
         \r\n"
    )
}

#[derive(Debug, Clone)]
struct HttpHit {
    method: String,
    path: String,
    peer: SocketAddr,
}

/// One fake gateway: an SSDP responder and an HTTP device on the same loopback address.
struct Fixture {
    ip: Ipv4Addr,
    ssdp_addr: SocketAddr,
    ssdp_socket: Arc<UdpSocket>,
    ssdp_sources: Arc<Mutex<Vec<SocketAddr>>>,
    http_addr: SocketAddr,
    hits: Arc<Mutex<Vec<HttpHit>>>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Fixture {
    /// Start the stub on `ip`. `answer_ssdp` controls whether a `M-SEARCH` gets an answer, and
    /// `control_url` is what the device description advertises.
    async fn start(ip: Ipv4Addr, answer_ssdp: bool, control_url: &str) -> Fixture {
        Fixture::start_with_device(ip, answer_ssdp, device_description(control_url)).await
    }

    /// Start the stub on `ip` with a custom device description.
    async fn start_with_device(ip: Ipv4Addr, answer_ssdp: bool, description: String) -> Fixture {
        Fixture::start_full(ip, answer_ssdp, description, None).await
    }

    /// Start a stub that stops mid-body on every answer under `truncate`.
    ///
    /// The answer declares the full body length, writes only part of it and closes, so the peer has
    /// to report a real body-read failure instead of a well-formed response.
    #[cfg(target_os = "linux")]
    async fn start_with_truncated_body(ip: Ipv4Addr, truncate: &'static str) -> Fixture {
        Fixture::start_full(ip, true, device_description("/ctl"), Some(truncate)).await
    }

    async fn start_full(
        ip: Ipv4Addr,
        answer_ssdp: bool,
        description: String,
        truncate: Option<&'static str>,
    ) -> Fixture {
        let listener = TcpListener::bind((ip, 0)).await.unwrap();
        let http_addr = listener.local_addr().unwrap();
        let socket = UdpSocket::bind((ip, 0)).await.unwrap();
        let ssdp_addr = socket.local_addr().unwrap();
        let socket = Arc::new(socket);
        let hits = Arc::new(Mutex::new(Vec::new()));
        let ssdp_sources = Arc::new(Mutex::new(Vec::new()));

        let mut tasks = vec![tokio::spawn(http_server(listener, hits.clone(), description, truncate))];
        if answer_ssdp {
            tasks.push(tokio::spawn(ssdp_responder(
                socket.clone(),
                ssdp_reply(&format!("http://{http_addr}/rootDesc.xml")),
                ssdp_sources.clone(),
            )));
        }

        Fixture {
            ip,
            ssdp_addr,
            ssdp_socket: socket,
            ssdp_sources,
            http_addr,
            hits,
            tasks,
        }
    }

    fn binding(&self, local_addr: Ipv4Addr) -> GatewayBinding {
        GatewayBinding {
            local_addr,
            gateway_addr: self.ip,
            interface: "lo".to_owned(),
        }
    }

    fn hits(&self) -> Vec<HttpHit> {
        self.hits.lock().unwrap().clone()
    }

    fn paths(&self) -> Vec<String> {
        self.hits().into_iter().map(|hit| hit.path).collect()
    }

    /// Source addresses of the `M-SEARCH` packets the responder actually received.
    fn ssdp_sources(&self) -> Vec<SocketAddr> {
        self.ssdp_sources.lock().unwrap().clone()
    }

    /// Wait for a `M-SEARCH` and return its source address.
    async fn recv_ssdp(&self) -> SocketAddr {
        let mut buf = [0u8; 2048];
        let (_, from) = tokio::time::timeout(Duration::from_secs(2), self.ssdp_socket.recv_from(&mut buf))
            .await
            .expect("no M-SEARCH was sent")
            .unwrap();
        from
    }

    /// Send an SSDP answer from this fixture's socket, whatever address it is bound to.
    async fn send_ssdp(&self, location: &str, to: SocketAddr) {
        self.ssdp_socket
            .send_to(ssdp_reply(location).as_bytes(), to)
            .await
            .unwrap();
    }
}

async fn ssdp_responder(socket: Arc<UdpSocket>, reply: String, sources: Arc<Mutex<Vec<SocketAddr>>>) {
    let mut buf = [0u8; 2048];
    while let Ok((_, from)) = socket.recv_from(&mut buf).await {
        sources.lock().unwrap().push(from);
        if socket.send_to(reply.as_bytes(), from).await.is_err() {
            return;
        }
    }
}

async fn http_server(
    listener: TcpListener,
    hits: Arc<Mutex<Vec<HttpHit>>>,
    description: String,
    truncate: Option<&'static str>,
) {
    while let Ok((mut stream, peer)) = listener.accept().await {
        let hits = hits.clone();
        let description = description.clone();
        tokio::spawn(async move {
            let Ok((method, path)) = read_request(&mut stream).await else {
                return;
            };
            hits.lock().unwrap().push(HttpHit {
                method,
                path: path.clone(),
                peer,
            });

            let body = if path.starts_with("/rootDesc.xml") {
                description
            } else if path.starts_with("/wan.xml") {
                SCPD.to_owned()
            } else if path.starts_with("/ctl") {
                soap_response()
            } else {
                String::new()
            };
            let truncated = truncate.is_some_and(|prefix| path.starts_with(prefix));
            // A truncated answer declares what it never writes, then closes the connection.
            let declared = if truncated { body.len() + 16 } else { body.len() };
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nContent-Length: {declared}\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let body = body.as_bytes();
            let written = if truncated { body.len() / 2 } else { body.len() };
            let _ = stream.write_all(&body[..written]).await;
            let _ = stream.flush().await;
        });
    }
}

/// Read one HTTP request and return its method and path.
async fn read_request(stream: &mut tokio::net::TcpStream) -> std::io::Result<(String, String)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let head_end = loop {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        buf.extend_from_slice(&chunk[..read]);
        if let Some(offset) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
            break offset + 4;
        }
        if buf.len() > 16 * 1024 {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
    };

    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut request_line = head.lines().next().unwrap_or_default().split_whitespace();
    let method = request_line.next().unwrap_or_default().to_owned();
    let path = request_line.next().unwrap_or_default().to_owned();

    let mut content_length: usize = 0;
    for line in head.lines() {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut remaining = content_length.saturating_sub(buf.len() - head_end);
    while remaining > 0 {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            break;
        }
        remaining = remaining.saturating_sub(read);
    }

    Ok((method, path))
}

/// Assert a search was rejected as unsupported instead of by a network failure.
fn assert_unsupported<T: std::fmt::Debug>(case: &str, result: Result<T, SearchError>) {
    match result {
        Err(SearchError::IoError(io)) if io.kind() == std::io::ErrorKind::Unsupported => {}
        other => panic!("{case}: expected an unsupported binding, got {other:?}"),
    }
}

/// Display text of one controlled HTTP error and of every cause the wrapper kept beneath it.
///
/// The vendor re-wraps the transport error, so the leaf is only visible by walking the chain.
fn cause_chain(error: &std::io::Error) -> String {
    let mut chain = error.to_string();
    let mut cause = error.get_ref().and_then(|inner| inner.source());
    while let Some(link) = cause {
        chain.push_str(": ");
        chain.push_str(&link.to_string());
        cause = link.source();
    }
    chain
}

/// Search options for a bound search that sends the `M-SEARCH` to `destination`.
fn options_with(binding: GatewayBinding, destination: SocketAddr) -> SearchOptions {
    SearchOptions {
        bind_addr: SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        broadcast_address: destination,
        timeout: Some(Duration::from_millis(800)),
        single_search_timeout: Some(Duration::from_millis(200)),
        gateway_ip_version: GatewayIpVersion::V4,
        allowed_gateway_ips: Vec::new(),
        gateway_binding: Some(binding),
        request_guard: None,
    }
}

/// Search options that trust `stub` and reach it through the binding.
///
/// Production sends to the SSDP multicast group; here the destination is the stub's own socket so
/// the test needs no group membership.
fn bound_options(stub: &Fixture, local_addr: Ipv4Addr) -> SearchOptions {
    options_with(stub.binding(local_addr), stub.ssdp_addr)
}

/// An SSDP responder that only listens on the real multicast group.
///
/// A unicast `M-SEARCH` aimed at the gateway never reaches it, which is how a gateway that ignores
/// unicast probes behaves.
struct GroupResponder {
    /// `239.255.255.250:<port>`: the destination a bound search has to use to reach the group.
    group: SocketAddr,
    socket: UdpSocket,
}

impl GroupResponder {
    async fn start() -> GroupResponder {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        socket.set_nonblocking(true).unwrap();
        // Join on loopback, the device every bound search in these tests is pinned to.
        socket
            .join_multicast_v4(&Ipv4Addr::new(239, 255, 255, 250), &Ipv4Addr::LOCALHOST)
            .unwrap();
        let port = socket.local_addr().unwrap().port();
        GroupResponder {
            group: SocketAddr::from((Ipv4Addr::new(239, 255, 255, 250), port)),
            socket: UdpSocket::from_std(socket).unwrap(),
        }
    }

    /// Wait for one `M-SEARCH` on the group and return the client's source address.
    async fn recv_search(&self) -> SocketAddr {
        let mut buf = [0u8; 2048];
        let (read, from) = tokio::time::timeout(Duration::from_secs(2), self.socket.recv_from(&mut buf))
            .await
            .expect("no M-SEARCH reached the SSDP multicast group")
            .unwrap();
        let request = std::str::from_utf8(&buf[..read]).unwrap();
        assert!(request.starts_with("M-SEARCH * HTTP/1.1\r\n"), "{request:?}");
        from
    }
}

#[cfg(not(target_os = "linux"))]
#[tokio::test]
async fn non_linux_binding_is_rejected_before_discovery_or_control_io() {
    use crate::aio::Provider;

    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let binding = GatewayBinding {
        local_addr: Ipv4Addr::LOCALHOST,
        gateway_addr: Ipv4Addr::LOCALHOST,
        interface: "lo".to_owned(),
    };

    assert_unsupported(
        "non-Linux search",
        search_gateway(options_with(binding.clone(), udp.local_addr().unwrap())).await,
    );
    let url = format!("http://{}/ctl", tcp.local_addr().unwrap());
    let result = super::Tokio::send_async_bound(&url, "action", "body", Some(&binding)).await;
    assert!(
        matches!(result, Err(crate::RequestError::IoError(ref error)) if error.kind() == std::io::ErrorKind::Unsupported),
        "bound control must be unsupported, got {result:?}"
    );

    let mut buf = [0u8; 64];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), udp.recv_from(&mut buf))
            .await
            .is_err()
    );
    assert!(tokio::time::timeout(Duration::from_millis(100), tcp.accept())
        .await
        .is_err());
}

#[derive(Debug, Default)]
struct RejectControlledFactory(std::sync::atomic::AtomicUsize);

impl crate::aio::controlled::Factory for RejectControlledFactory {
    fn datagram(
        &self,
        _binding: &GatewayBinding,
        _protocol: crate::aio::controlled::Protocol,
        _purpose: crate::aio::controlled::Purpose,
    ) -> std::io::Result<Box<dyn crate::aio::controlled::Datagram>> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "test factory rejected",
        ))
    }
}

#[tokio::test]
async fn controlled_guard_rejects_direct_discovery_and_http_without_io() {
    use crate::aio::{Provider, RequestGuard};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let occupied = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let factory = Arc::new(RejectControlledFactory::default());
    let checks = Arc::new(AtomicUsize::new(0));
    let observed_checks = checks.clone();
    let guard = RequestGuard::new(move || {
        observed_checks.fetch_add(1, Ordering::SeqCst);
        Ok(())
    })
    .with_io(factory.clone());
    let options = || SearchOptions {
        bind_addr: occupied.local_addr().unwrap(),
        broadcast_address: udp.local_addr().unwrap(),
        request_guard: Some(guard.clone()),
        ..Default::default()
    };

    assert_unsupported("gateway search", search_gateway(options()).await);
    assert!(
        matches!(super::search_device(options(), super::SearchTarget::Wan).await,
        Err(SearchError::IoError(ref error)) if error.kind() == std::io::ErrorKind::Unsupported)
    );
    assert!(matches!(super::discover(options(), super::SearchTarget::Wan).await,
        Err(SearchError::IoError(ref error)) if error.kind() == std::io::ErrorKind::Unsupported));
    #[cfg(feature = "ipv6")]
    assert_unsupported("firewall search", super::search_ipv6_firewall_gateway(options()).await);

    let addr = tcp.local_addr().unwrap();
    let url = format!("http://{addr}/ctl");
    let result = super::Tokio::send_async_guarded(&url, "action", "body", None, Some(&guard)).await;
    assert!(
        matches!(result, Err(crate::RequestError::IoError(ref error)) if error.kind() == std::io::ErrorKind::Unsupported)
    );
    assert!(
        matches!(super::get_control_urls(&addr, "/root", &[], None, Some(&guard)).await,
        Err(SearchError::IoError(ref error)) if error.kind() == std::io::ErrorKind::Unsupported)
    );
    assert!(
        matches!(super::get_control_schemas(&addr, "/schema", None, Some(&guard)).await,
        Err(SearchError::IoError(ref error)) if error.kind() == std::io::ErrorKind::Unsupported)
    );
    let mut socket = super::SearchSocket::Default(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    assert!(
        matches!(super::send_search_request(&mut socket, udp.local_addr().unwrap(), Some(&guard)).await,
        Err(SearchError::IoError(ref error)) if error.kind() == std::io::ErrorKind::Unsupported)
    );

    assert_eq!(
        factory.0.load(Ordering::SeqCst),
        0,
        "factory must not be used when binding is missing"
    );
    assert_eq!(
        checks.load(Ordering::SeqCst),
        3,
        "each direct HTTP request checks its guard before rejecting a missing binding"
    );
    let mut buf = [0u8; 64];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), udp.recv_from(&mut buf))
            .await
            .is_err()
    );
    assert!(tokio::time::timeout(Duration::from_millis(100), tcp.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn gateway_with_controlled_guard_rejects_soap_without_fallback() {
    let stub = Fixture::start(Ipv4Addr::LOCALHOST, true, "/ctl").await;
    let options = bound_options(&stub, Ipv4Addr::LOCALHOST);
    let mut gateway = search_gateway(options).await.expect("ordinary discovery succeeds");
    let hits_before = stub.hits().len();
    let factory = Arc::new(RejectControlledFactory::default());
    gateway.request_guard = Some(crate::aio::RequestGuard::new(|| Ok(())).with_io(factory.clone()));
    let result = gateway.get_external_ip().await;
    assert!(
        matches!(result, Err(crate::GetExternalIpError::RequestError(crate::RequestError::IoError(ref error)))
        if error.kind() == std::io::ErrorKind::Unsupported)
    );
    assert_eq!(
        stub.hits().len(),
        hits_before,
        "controlled SOAP must not use the default HTTP transport"
    );
    assert_eq!(factory.0.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct HttpFactory;

#[cfg(target_os = "linux")]
impl crate::aio::controlled::Factory for HttpFactory {
    fn datagram(
        &self,
        _: &GatewayBinding,
        _: crate::aio::controlled::Protocol,
        _: crate::aio::controlled::Purpose,
    ) -> std::io::Result<Box<dyn crate::aio::controlled::Datagram>> {
        Err(std::io::ErrorKind::Unsupported.into())
    }

    fn http<'a>(
        &'a self,
        _: &'a GatewayBinding,
        _: crate::aio::controlled::Purpose,
        request: crate::aio::controlled::HttpRequest,
        _: Option<u64>,
    ) -> crate::aio::controlled::IoFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let stream = tokio::net::TcpStream::connect(request.target).await?;
            super::http_with_io(stream, request, tokio::time::Instant::now() + Duration::from_secs(2)).await
        })
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn controlled_http_loopback_description_schema_and_soap() {
    use crate::aio::{Provider, RequestGuard};
    let stub = Fixture::start(Ipv4Addr::LOCALHOST, false, "/ctl").await;
    let binding = stub.binding(Ipv4Addr::LOCALHOST);
    let guard = RequestGuard::new(|| Ok(())).with_io(Arc::new(HttpFactory));
    let urls = super::get_control_urls(
        &stub.http_addr,
        "/rootDesc.xml",
        &[IpAddr::V4(stub.ip)],
        Some(&binding),
        Some(&guard),
    )
    .await
    .unwrap();
    let wan = urls.wan.unwrap();
    let schemas = super::get_control_schemas(&stub.http_addr, &wan.control_schema_url, Some(&binding), Some(&guard))
        .await
        .unwrap();
    assert!(schemas.contains_key("GetExternalIPAddress"));
    let text = super::Tokio::send_async_guarded(
        &format!("http://{}/ctl?q=1", stub.http_addr),
        "\"urn:test#GetExternalIPAddress\"",
        "body",
        Some(&binding),
        Some(&guard),
    )
    .await
    .unwrap();
    assert!(text.contains("GetExternalIPAddressResponse"));
    assert_eq!(stub.paths(), vec!["/rootDesc.xml", "/wan.xml", "/ctl?q=1"]);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn controlled_http_cleanup_and_framing_reject_before_callback() {
    use crate::aio::controlled::{HttpRequest, Method, Purpose};
    let binding = GatewayBinding {
        local_addr: Ipv4Addr::LOCALHOST,
        gateway_addr: Ipv4Addr::LOCALHOST,
        interface: "lo".into(),
    };
    let guard = crate::aio::RequestGuard::new(|| Ok(()))
        .with_io(Arc::new(RejectControlledFactory::default()))
        .with_purpose(Purpose::Cleanup {
            internal_port: 1,
            external_port: 2,
            nonce: None,
        });
    let request = |action: &str| HttpRequest {
        target: SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
        method: Method::Post,
        path_and_query: "/ctl".into(),
        headers: vec![("SOAPAction".into(), format!("\"urn:test#{action}\""))],
        body: vec![],
    };
    for action in ["AddPortMapping", "AddAnyPortMapping", "GetExternalIPAddress"] {
        assert_eq!(
            super::controlled_request(Some(&binding), &guard, request(action), None)
                .await
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }
    for action in ["GetGenericPortMappingEntry", "DeletePortMapping"] {
        assert_eq!(
            super::controlled_request(Some(&binding), &guard, request(action), None)
                .await
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::Unsupported
        );
    }
    let mut bad = request("DeletePortMapping");
    bad.headers.push(("Transfer-Encoding".into(), "chunked".into()));
    assert_eq!(
        super::controlled_request(Some(&binding), &guard, bad, None)
            .await
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidInput
    );
    let mut bad = request("DeletePortMapping");
    bad.target = SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), 9));
    assert_eq!(
        super::controlled_request(Some(&binding), &guard, bad, None)
            .await
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::Unsupported
    );
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct OversizeFactory;

#[cfg(target_os = "linux")]
impl crate::aio::controlled::Factory for OversizeFactory {
    fn datagram(
        &self,
        _: &GatewayBinding,
        _: crate::aio::controlled::Protocol,
        _: crate::aio::controlled::Purpose,
    ) -> std::io::Result<Box<dyn crate::aio::controlled::Datagram>> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    fn http<'a>(
        &'a self,
        _: &'a GatewayBinding,
        _: crate::aio::controlled::Purpose,
        _: crate::aio::controlled::HttpRequest,
        _: Option<u64>,
    ) -> crate::aio::controlled::IoFuture<'a, Vec<u8>> {
        Box::pin(async { Ok(vec![0; crate::common::options::MAX_RESPONSE_BYTES + 1]) })
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn controlled_http_rejects_oversize_and_invalid_framing() {
    use crate::aio::controlled::{HttpRequest, Method};
    let binding = GatewayBinding {
        local_addr: Ipv4Addr::LOCALHOST,
        gateway_addr: Ipv4Addr::LOCALHOST,
        interface: "lo".into(),
    };
    let guard = crate::aio::RequestGuard::new(|| Ok(())).with_io(Arc::new(OversizeFactory));
    let request = HttpRequest {
        target: SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
        method: Method::Get,
        path_and_query: "/".into(),
        headers: vec![],
        body: vec![],
    };
    assert_eq!(
        super::controlled_request(Some(&binding), &guard, request.clone(), None)
            .await
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidData
    );
    for path in ["http://example.com/", "//example.com/", "/x\r\nX: y", "/x#fragment"] {
        let mut bad = request.clone();
        bad.path_and_query = path.into();
        assert_eq!(
            super::controlled_request(Some(&binding), &guard, bad, None)
                .await
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
    }
    for headers in [
        vec![("Host".into(), "other".into())],
        vec![("Content-Type".into(), "x\nother".into())],
        vec![("SOAPAction".into(), "x".into()), ("soapaction".into(), "y".into())],
    ] {
        let mut bad = request.clone();
        bad.headers = headers;
        assert_eq!(
            super::controlled_request(Some(&binding), &guard, bad, None)
                .await
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
    }
}

#[tokio::test]
async fn controlled_http_codec_deadline_and_cancellation_close_stream() {
    use crate::aio::controlled::{HttpRequest, Method};
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = listener.local_addr().unwrap();
    let request = || HttpRequest {
        target,
        method: Method::Get,
        path_and_query: "/".into(),
        headers: vec![],
        body: vec![],
    };
    let stream = tokio::net::TcpStream::connect(target).await.unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let error = super::http_with_io(
        stream,
        request(),
        tokio::time::Instant::now() + Duration::from_millis(50),
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    let mut data = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), peer.read_to_end(&mut data))
        .await
        .unwrap()
        .unwrap();
    assert!(data.starts_with(b"GET / HTTP/1.1\r\n"));

    let stream = tokio::net::TcpStream::connect(target).await.unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let task = tokio::spawn(super::http_with_io(
        stream,
        request(),
        tokio::time::Instant::now() + Duration::from_secs(10),
    ));
    let mut buf = [0; 1024];
    tokio::time::timeout(Duration::from_secs(1), peer.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    task.abort();
    let _ = task.await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), peer.read(&mut buf))
            .await
            .unwrap()
            .unwrap(),
        0
    );
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SsdpMode {
    Real,
    CreateError,
    WrongLocal,
    Partial,
    Oversize,
    RecvError,
    HttpUnsupported,
    HttpDenied,
    HttpSchemaUnsupported,
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct SsdpFactory {
    mode: SsdpMode,
    sends: Arc<std::sync::atomic::AtomicUsize>,
    receives: Arc<std::sync::atomic::AtomicUsize>,
    http: Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(target_os = "linux")]
impl SsdpFactory {
    fn new(mode: SsdpMode) -> Self {
        Self {
            mode,
            sends: Arc::default(),
            receives: Arc::default(),
            http: Arc::default(),
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct SsdpDatagram {
    socket: UdpSocket,
    mode: SsdpMode,
    sends: Arc<std::sync::atomic::AtomicUsize>,
    receives: Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(target_os = "linux")]
impl crate::aio::controlled::Datagram for SsdpDatagram {
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    fn connect(&self, _: SocketAddr) -> std::io::Result<()> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    fn send<'a>(&'a self, _: &'a [u8]) -> crate::aio::controlled::IoFuture<'a, usize> {
        Box::pin(async { Err(std::io::ErrorKind::Unsupported.into()) })
    }
    fn recv<'a>(&'a self, _: &'a mut [u8]) -> crate::aio::controlled::IoFuture<'a, usize> {
        Box::pin(async { Err(std::io::ErrorKind::Unsupported.into()) })
    }
    fn send_to<'a>(&'a self, bytes: &'a [u8], target: SocketAddr) -> crate::aio::controlled::IoFuture<'a, usize> {
        Box::pin(async move {
            self.sends.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.mode == SsdpMode::Partial {
                return Ok(bytes.len() - 1);
            }
            self.socket.send_to(bytes, target).await
        })
    }
    fn recv_from<'a>(&'a self, bytes: &'a mut [u8]) -> crate::aio::controlled::IoFuture<'a, (usize, SocketAddr)> {
        Box::pin(async move {
            self.receives.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match self.mode {
                SsdpMode::Oversize => Ok((bytes.len() + 1, self.socket.local_addr()?)),
                SsdpMode::RecvError => Err(std::io::ErrorKind::WouldBlock.into()),
                _ => {
                    let mut packet = vec![0; bytes.len() + 1];
                    let (len, from) = self.socket.recv_from(&mut packet).await?;
                    if len > bytes.len() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "truncated SSDP datagram",
                        ));
                    }
                    bytes[..len].copy_from_slice(&packet[..len]);
                    Ok((len, from))
                }
            }
        })
    }
}

#[cfg(target_os = "linux")]
impl crate::aio::controlled::Factory for SsdpFactory {
    fn datagram(
        &self,
        binding: &GatewayBinding,
        protocol: crate::aio::controlled::Protocol,
        purpose: crate::aio::controlled::Purpose,
    ) -> std::io::Result<Box<dyn crate::aio::controlled::Datagram>> {
        assert_eq!(protocol, crate::aio::controlled::Protocol::UpnpSsdp);
        assert_eq!(purpose, crate::aio::controlled::Purpose::Live);
        if self.mode == SsdpMode::CreateError {
            return Err(std::io::ErrorKind::Unsupported.into());
        }
        let local = if self.mode == SsdpMode::WrongLocal {
            Ipv4Addr::new(127, 0, 0, 2)
        } else {
            binding.local_addr
        };
        let socket = std::net::UdpSocket::bind((local, 0))?;
        socket.set_nonblocking(true)?;
        socket2::SockRef::from(&socket).set_multicast_if_v4(&binding.local_addr)?;
        Ok(Box::new(SsdpDatagram {
            socket: UdpSocket::from_std(socket)?,
            mode: self.mode,
            sends: self.sends.clone(),
            receives: self.receives.clone(),
        }))
    }
    fn http<'a>(
        &'a self,
        binding: &'a GatewayBinding,
        purpose: crate::aio::controlled::Purpose,
        request: crate::aio::controlled::HttpRequest,
        scope: Option<u64>,
    ) -> crate::aio::controlled::IoFuture<'a, Vec<u8>> {
        let count = self.http.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        match self.mode {
            SsdpMode::HttpSchemaUnsupported if count > 0 => {
                Box::pin(async { Err(std::io::ErrorKind::Unsupported.into()) })
            }
            // The two HTTP refusals carry their own text, so a caller can tell the actual cause
            // apart from the bare `ErrorKind` the vendor classification reports.
            SsdpMode::HttpUnsupported => Box::pin(async {
                Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "controlled HTTP leaf unsupported",
                ))
            }),
            SsdpMode::HttpDenied => Box::pin(async {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "controlled HTTP leaf denied",
                ))
            }),
            _ => Box::pin(async move {
                crate::aio::controlled::Factory::http(&HttpFactory, binding, purpose, request, scope).await
            }),
        }
    }
}

#[cfg(target_os = "linux")]
fn controlled_options(stub: &Fixture, factory: Arc<SsdpFactory>) -> SearchOptions {
    let mut options = bound_options(stub, Ipv4Addr::LOCALHOST);
    options.request_guard = Some(crate::aio::RequestGuard::new(|| Ok(())).with_io(factory));
    options
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn controlled_ssdp_multicast_source_filter_and_http_chain() {
    use std::sync::atomic::Ordering;
    let gateway = Fixture::start(Ipv4Addr::LOCALHOST, false, "/ctl").await;
    let forger = Fixture::start(Ipv4Addr::new(127, 0, 0, 2), false, "/ctl").await;
    let group = GroupResponder::start().await;
    let factory = Arc::new(SsdpFactory::new(SsdpMode::Real));
    let mut options = controlled_options(&gateway, factory.clone());
    options.broadcast_address = group.group;
    options.timeout = Some(Duration::from_secs(2));
    let search = tokio::spawn(search_gateway(options));
    let client = group.recv_search().await;
    assert_eq!(client.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    forger
        .send_ssdp(&format!("http://{}/rootDesc.xml", gateway.http_addr), client)
        .await;
    gateway
        .send_ssdp(&format!("http://{}/rootDesc.xml", forger.http_addr), client)
        .await;
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(factory.http.load(Ordering::SeqCst), 0);
    gateway
        .send_ssdp(&format!("http://{}/rootDesc.xml", gateway.http_addr), client)
        .await;
    let found = tokio::time::timeout(Duration::from_secs(3), search)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(found.get_external_ip().await.unwrap(), IpAddr::V4(EXTERNAL_IP));
    assert_eq!(gateway.paths(), vec!["/rootDesc.xml", "/wan.xml", "/ctl"]);
    assert!(forger.paths().is_empty());
    assert_eq!(factory.http.load(Ordering::SeqCst), 3);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn controlled_ssdp_errors_are_fatal_and_bounded() {
    use std::sync::atomic::Ordering;
    let stub = Fixture::start(Ipv4Addr::LOCALHOST, true, "/ctl").await;
    for (mode, kind) in [
        (SsdpMode::CreateError, std::io::ErrorKind::Unsupported),
        (SsdpMode::WrongLocal, std::io::ErrorKind::Unsupported),
        (SsdpMode::Partial, std::io::ErrorKind::WriteZero),
        (SsdpMode::Oversize, std::io::ErrorKind::InvalidData),
        (SsdpMode::RecvError, std::io::ErrorKind::WouldBlock),
        (SsdpMode::HttpUnsupported, std::io::ErrorKind::Unsupported),
        (SsdpMode::HttpDenied, std::io::ErrorKind::PermissionDenied),
    ] {
        let factory = Arc::new(SsdpFactory::new(mode));
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            search_gateway(controlled_options(&stub, factory.clone())),
        )
        .await
        .unwrap();
        assert!(
            matches!(result, Err(SearchError::IoError(ref e)) if e.kind() == kind),
            "{mode:?}: {result:?}"
        );
        if matches!(mode, SsdpMode::HttpUnsupported | SsdpMode::HttpDenied) {
            // The kind alone is not the cause: the wrapper must keep the codec's own leaf text.
            let Err(SearchError::IoError(error)) = &result else {
                panic!("{mode:?}: expected a controlled HTTP io error, got {result:?}");
            };
            let leaf = if mode == SsdpMode::HttpUnsupported {
                "controlled HTTP leaf unsupported"
            } else {
                "controlled HTTP leaf denied"
            };
            let chain = cause_chain(error);
            assert!(
                chain.contains(leaf),
                "{mode:?}: the leaf cause was flattened away: {chain:?}"
            );
        }
        if mode == SsdpMode::Partial {
            assert_eq!(factory.sends.load(Ordering::SeqCst), 1);
        }
        if matches!(mode, SsdpMode::Oversize | SsdpMode::RecvError) {
            assert_eq!(factory.receives.load(Ordering::SeqCst), 1);
        }
        if matches!(mode, SsdpMode::HttpUnsupported | SsdpMode::HttpDenied) {
            assert_eq!(factory.http.load(Ordering::SeqCst), 1);
        } else {
            assert_eq!(factory.http.load(Ordering::SeqCst), 0);
        }
    }
    assert!(stub.paths().is_empty());
}

/// A real loopback answer that declares more body than it writes and then closes.
///
/// The description is served in full and the SCPD answer is cut, so this separates a codec failure
/// from a host decision: the failure must be fatal instead of silently retried, and the requests
/// must appear in the order the chain really uses.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn controlled_http_truncated_body_keeps_the_codec_cause_and_stays_fatal() {
    use std::sync::atomic::Ordering;
    let stub = Fixture::start_with_truncated_body(Ipv4Addr::LOCALHOST, "/wan.xml").await;
    let factory = Arc::new(SsdpFactory::new(SsdpMode::Real));
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        search_gateway(controlled_options(&stub, factory.clone())),
    )
    .await
    .expect("a truncated answer must fail before the search deadline");
    let Err(SearchError::IoError(error)) = &result else {
        panic!("a truncated SCPD body must be fatal instead of retried: {result:?}");
    };
    // A codec failure, not a timeout nor a host permission decision.
    assert_eq!(error.kind(), std::io::ErrorKind::Other, "{result:?}");
    // The cause is kept, not reduced to the kind: the codec error is the wrapper's source and it
    // names what actually failed.
    let codec = error
        .get_ref()
        .expect("the controlled wrapper keeps the codec error as its cause");
    let leaf = codec
        .source()
        .expect("the codec error is kept below the wrapper")
        .to_string();
    assert!(
        !leaf.trim().is_empty(),
        "the codec cause must name what failed: {leaf:?}"
    );
    // Description first, SCPD second, and no third request: nothing fell back or retried.
    assert_eq!(factory.http.load(Ordering::SeqCst), 2);
    assert_eq!(stub.paths(), vec!["/rootDesc.xml", "/wan.xml"]);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn controlled_ssdp_invalid_xml_is_skipped_but_schema_io_error_is_fatal() {
    use std::sync::atomic::Ordering;
    let bad = Fixture::start_with_device(Ipv4Addr::LOCALHOST, false, "<broken".into()).await;
    let gateway = Fixture::start(Ipv4Addr::LOCALHOST, false, "/ctl").await;
    let factory = Arc::new(SsdpFactory::new(SsdpMode::HttpSchemaUnsupported));
    let mut options = controlled_options(&gateway, factory.clone());
    options.timeout = Some(Duration::from_secs(2));
    let search = tokio::spawn(search_gateway(options));
    let client = gateway.recv_ssdp().await;
    gateway
        .send_ssdp(&format!("http://{}/rootDesc.xml", bad.http_addr), client)
        .await;
    tokio::time::timeout(Duration::from_secs(1), async {
        while bad.hits().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    // Use a separate factory mode to let the bad description pass through the real codec;
    // the second callback is the next description and must fail immediately.
    gateway
        .send_ssdp(&format!("http://{}/rootDesc.xml", gateway.http_addr), client)
        .await;
    let result = tokio::time::timeout(Duration::from_secs(3), search)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Err(SearchError::IoError(ref e)) if e.kind() == std::io::ErrorKind::Unsupported));
    assert_eq!(factory.http.load(Ordering::SeqCst), 2);
    assert_eq!(bad.paths(), vec!["/rootDesc.xml"]);
    assert!(gateway.paths().is_empty());

    let stub = Fixture::start(Ipv4Addr::LOCALHOST, true, "/ctl").await;
    let factory = Arc::new(SsdpFactory::new(SsdpMode::HttpSchemaUnsupported));
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        search_gateway(controlled_options(&stub, factory.clone())),
    )
    .await
    .unwrap();
    assert!(matches!(result, Err(SearchError::IoError(ref e)) if e.kind() == std::io::ErrorKind::Unsupported));
    assert_eq!(factory.http.load(Ordering::SeqCst), 2);
    assert_eq!(stub.paths(), vec!["/rootDesc.xml"]);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn controlled_ssdp_explicit_bind_port_mismatch_is_rejected() {
    let stub = Fixture::start(Ipv4Addr::LOCALHOST, false, "/ctl").await;
    let occupied = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let factory = Arc::new(SsdpFactory::new(SsdpMode::Real));
    let mut options = controlled_options(&stub, factory.clone());
    options.bind_addr = occupied.local_addr().unwrap();
    assert_unsupported("controlled bind port", search_gateway(options).await);
    assert_eq!(factory.sends.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn controlled_http_codec_preserves_fault_and_wire_framing_and_bounds_response() {
    use crate::aio::controlled::{HttpRequest, Method};
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        let mut chunk = [0; 1024];
        loop {
            let n = stream.read(&mut chunk).await.unwrap();
            assert!(n > 0);
            bytes.extend_from_slice(&chunk[..n]);
            if bytes.ends_with(b"\r\n\r\nbody") {
                break;
            }
        }
        let text = String::from_utf8(bytes).unwrap();
        let lower = text.to_ascii_lowercase();
        assert!(text.starts_with("POST /ctl?q=1 HTTP/1.1\r\n"));
        assert!(lower.contains(&format!("\r\nhost: {target}\r\n")));
        assert!(lower.contains("\r\ncontent-length: 4\r\n"));
        assert!(lower.contains("\r\nconnection: close\r\n"));
        assert!(lower.contains("\r\nsoapaction: \"urn:test#deleteportmapping\"\r\n"));
        assert!(lower.contains("\r\ncontent-type: text/xml\r\n"));
        assert!(!lower.contains("transfer-encoding:"));
        let body = r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>725</errorCode><errorDescription>OnlyPermanentLeasesSupported</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>"#;
        stream
            .write_all(
                format!(
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_request(&mut stream).await.unwrap();
        let len = crate::common::options::MAX_RESPONSE_BYTES + 1;
        stream
            .write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let _ = stream.write_all(&vec![b'x'; len]).await;
    });
    let request = HttpRequest {
        target,
        method: Method::Post,
        path_and_query: "/ctl?q=1".into(),
        headers: vec![
            ("SOAPAction".into(), "\"urn:test#DeletePortMapping\"".into()),
            ("Content-Type".into(), "text/xml".into()),
        ],
        body: b"body".to_vec(),
    };
    let stream = tokio::net::TcpStream::connect(target).await.unwrap();
    let body = super::http_with_io(
        stream,
        request.clone(),
        tokio::time::Instant::now() + Duration::from_secs(2),
    )
    .await
    .unwrap();
    let parsed = crate::common::parsing::parse_response(String::from_utf8(body).unwrap(), "DeletePortMappingResponse");
    assert!(matches!(parsed, Err(crate::RequestError::ErrorCode(725, _))));
    let stream = tokio::net::TcpStream::connect(target).await.unwrap();
    assert!(
        super::http_with_io(stream, request, tokio::time::Instant::now() + Duration::from_secs(2))
            .await
            .is_err()
    );
    server.await.unwrap();
}

#[tokio::test]
async fn gateway_bound_rejects_invalid_binding_without_io() {
    let listener = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0)).await.unwrap();
    let target = listener.local_addr().unwrap();

    let binding = |local_addr: Ipv4Addr, gateway_addr: Ipv4Addr, interface: &str| GatewayBinding {
        local_addr,
        gateway_addr,
        interface: interface.to_owned(),
    };
    let options = |binding: GatewayBinding, bind_addr: SocketAddr| SearchOptions {
        bind_addr,
        ..options_with(binding, target)
    };

    let local = Ipv4Addr::new(127, 0, 0, 2);
    let gateway = Ipv4Addr::new(127, 0, 0, 2);
    let cases = [
        // Unusable addresses.
        (
            "unspecified local",
            options(
                binding(Ipv4Addr::UNSPECIFIED, gateway, "lo"),
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            ),
        ),
        (
            "multicast gateway",
            options(
                binding(local, Ipv4Addr::new(239, 0, 0, 1), "lo"),
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            ),
        ),
        (
            "broadcast gateway",
            options(
                binding(local, Ipv4Addr::BROADCAST, "lo"),
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            ),
        ),
        // Unusable device names.
        (
            "empty interface",
            options(
                binding(local, gateway, ""),
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            ),
        ),
        (
            "interface with slash",
            options(
                binding(local, gateway, "eth0/../x"),
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            ),
        ),
        (
            "interface too long",
            options(
                binding(local, gateway, "0123456789abcdef"),
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            ),
        ),
        (
            "interface not ascii",
            options(
                binding(local, gateway, "ethé"),
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            ),
        ),
        // A bind address that contradicts the binding.
        (
            "contradicting bind address",
            options(
                binding(local, gateway, "lo"),
                SocketAddr::from((Ipv4Addr::new(127, 0, 0, 9), 0)),
            ),
        ),
    ];

    for (name, options) in cases {
        let result = tokio::time::timeout(Duration::from_secs(2), search_gateway(options))
            .await
            .unwrap_or_else(|_| panic!("{name} must fail without waiting for a response"));
        assert_unsupported(name, result);
    }

    let mut buf = [0u8; 64];
    let received = tokio::time::timeout(Duration::from_millis(200), listener.recv_from(&mut buf)).await;
    assert!(received.is_err(), "an invalid binding must not send any M-SEARCH");
}

#[tokio::test]
async fn gateway_bound_rejects_ssdp_responder_outside_binding() {
    // The trusted gateway receives the M-SEARCH but never answers itself.
    let gateway = Fixture::start(Ipv4Addr::new(127, 0, 0, 2), false, "/ctl").await;
    // A different host forges the answer, with a device of its own.
    let forger = Fixture::start(Ipv4Addr::new(127, 0, 0, 3), false, "/ctl").await;

    let search = tokio::spawn(search_gateway(bound_options(&gateway, Ipv4Addr::new(127, 0, 0, 2))));
    let source = gateway.recv_ssdp().await;
    // The trusted address must also be the real UDP source of the M-SEARCH.
    assert_eq!(source.ip(), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)));
    forger
        .send_ssdp(&format!("http://{}/rootDesc.xml", forger.http_addr), source)
        .await;

    let result = tokio::time::timeout(Duration::from_secs(3), search)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(result, Err(SearchError::NoResponseWithinTimeout)),
        "a forged answer must be ignored, got {result:?}"
    );
    assert!(
        forger.paths().is_empty(),
        "the forged device must never receive HTTP, got {:?}",
        forger.paths()
    );
    assert!(gateway.paths().is_empty());
}

#[tokio::test]
async fn gateway_bound_search_multicasts_and_accepts_only_the_gateway() {
    // RouterOS answers a multicast M-SEARCH and ignores a unicast one, so a bound search must keep
    // using the group and then trust only `binding.gateway_addr`.
    let gateway = Fixture::start(Ipv4Addr::new(127, 0, 0, 2), false, "/ctl").await;
    let forger = Fixture::start(Ipv4Addr::new(127, 0, 0, 3), false, "/ctl").await;
    let group = GroupResponder::start().await;
    let local = Ipv4Addr::new(127, 0, 0, 2);

    let mut options = options_with(gateway.binding(local), group.group);
    options.timeout = Some(Duration::from_secs(2));
    let search = tokio::spawn(search_gateway(options));

    let client = group.recv_search().await;
    assert_eq!(
        client.ip(),
        IpAddr::V4(local),
        "the multicast probe must leave from the bound address"
    );

    // Both the gateway and a foreign host answer; only the gateway may be used.
    gateway
        .send_ssdp(&format!("http://{}/rootDesc.xml", gateway.http_addr), client)
        .await;
    forger
        .send_ssdp(&format!("http://{}/rootDesc.xml", forger.http_addr), client)
        .await;

    let found = tokio::time::timeout(Duration::from_secs(3), search)
        .await
        .unwrap()
        .unwrap()
        .expect("the bound gateway must be found through the multicast search");
    assert_eq!(found.addr, gateway.http_addr);
    assert!(
        gateway.paths().iter().any(|path| path.starts_with("/rootDesc.xml")),
        "the bound gateway must serve the device description, got {:?}",
        gateway.paths()
    );
    assert!(
        forger.paths().is_empty(),
        "a foreign responder must never be used, got {:?}",
        forger.paths()
    );
}

#[tokio::test]
async fn gateway_bound_search_uses_the_requested_destination() {
    // A bound search must keep sending to the configured SSDP destination; rewriting it into a
    // unicast probe at the gateway hides gateways that only answer the multicast address.
    let gateway = Fixture::start(Ipv4Addr::new(127, 0, 0, 2), false, "/ctl").await;
    let destination = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 9), 0)).await.unwrap();
    let local = Ipv4Addr::new(127, 0, 0, 2);

    let mut options = options_with(gateway.binding(local), destination.local_addr().unwrap());
    options.timeout = Some(Duration::from_secs(2));
    let search = tokio::spawn(search_gateway(options));

    let mut buf = [0u8; 2048];
    let (read, from) = tokio::time::timeout(Duration::from_secs(2), destination.recv_from(&mut buf))
        .await
        .expect("the M-SEARCH must reach the configured destination, not the gateway")
        .unwrap();
    let request = std::str::from_utf8(&buf[..read]).unwrap();
    assert!(request.starts_with("M-SEARCH * HTTP/1.1\r\n"), "{request:?}");
    assert_eq!(
        from.ip(),
        IpAddr::V4(local),
        "the probe must leave from the bound address"
    );

    // The bound gateway answers from its own address, the only one allowed to answer.
    gateway
        .send_ssdp(&format!("http://{}/rootDesc.xml", gateway.http_addr), from)
        .await;
    let found = tokio::time::timeout(Duration::from_secs(3), search)
        .await
        .unwrap()
        .unwrap()
        .expect("the bound gateway must be found");
    assert_eq!(found.addr, gateway.http_addr);
    assert!(gateway.paths().iter().any(|path| path.starts_with("/rootDesc.xml")));
}

#[tokio::test]
async fn gateway_bound_search_times_out_without_an_answer() {
    let gateway = Fixture::start(Ipv4Addr::new(127, 0, 0, 2), false, "/ctl").await;
    let local = Ipv4Addr::new(127, 0, 0, 2);

    let result = tokio::time::timeout(Duration::from_secs(3), search_gateway(bound_options(&gateway, local)))
        .await
        .expect("the search must respect its own timeout");
    assert!(
        matches!(result, Err(SearchError::NoResponseWithinTimeout)),
        "a silent gateway must fail as before, got {result:?}"
    );
    assert!(gateway.paths().is_empty(), "no HTTP may be sent to a silent gateway");
    // The probe was sent on the bound socket; it just got no answer.
    assert_eq!(gateway.recv_ssdp().await.ip(), IpAddr::V4(local));
}

#[tokio::test]
async fn gateway_bound_requests_leave_from_local_address() {
    let stub = Fixture::start(Ipv4Addr::new(127, 0, 0, 2), true, "/ctl").await;
    let local = Ipv4Addr::new(127, 0, 0, 2);

    let gateway = tokio::time::timeout(Duration::from_secs(3), search_gateway(bound_options(&stub, local)))
        .await
        .unwrap()
        .expect("the stub gateway must be found");

    assert!(gateway.gateway_binding.is_some());
    // The SSDP responder observed the real UDP source of every M-SEARCH.
    let sources = stub.ssdp_sources();
    assert!(!sources.is_empty(), "the stub must have received a M-SEARCH");
    for source in sources {
        assert_eq!(source.ip(), IpAddr::V4(local), "M-SEARCH left from {source}");
    }
    let paths = stub.paths();
    assert!(paths.iter().any(|path| path.starts_with("/rootDesc.xml")), "{paths:?}");
    assert!(paths.iter().any(|path| path.starts_with("/wan.xml")), "{paths:?}");
    for hit in stub.hits() {
        assert_eq!(
            hit.peer.ip(),
            IpAddr::V4(local),
            "{} {} left from {}",
            hit.method,
            hit.path,
            hit.peer
        );
    }

    let external = gateway
        .get_external_ip()
        .await
        .expect("the bound SOAP request must reach the stub");
    assert_eq!(external, IpAddr::V4(EXTERNAL_IP));

    let soap = stub
        .hits()
        .into_iter()
        .find(|hit| hit.method == "POST")
        .expect("a SOAP request must have been made");
    assert_eq!(soap.peer.ip(), IpAddr::V4(local));
}

#[tokio::test]
async fn gateway_bound_rejects_device_urls_outside_binding() {
    let foreign = Fixture::start(Ipv4Addr::new(127, 0, 0, 4), false, "/ctl").await;
    let stub = Fixture::start(
        Ipv4Addr::new(127, 0, 0, 2),
        true,
        &format!("http://{}/ctl", foreign.http_addr),
    )
    .await;

    let result = tokio::time::timeout(
        Duration::from_secs(3),
        search_gateway(bound_options(&stub, Ipv4Addr::new(127, 0, 0, 2))),
    )
    .await
    .unwrap();

    assert!(
        matches!(result, Err(SearchError::NoResponseWithinTimeout)),
        "a device outside the binding must not be used, got {result:?}"
    );
    assert!(foreign.paths().is_empty(), "no fallback to the foreign device");
}

#[tokio::test]
async fn gateway_bound_rejects_control_url_outside_binding() {
    let foreign = Fixture::start(Ipv4Addr::new(127, 0, 0, 4), false, "/ctl").await;
    let stub = Fixture::start(Ipv4Addr::new(127, 0, 0, 2), true, "/ctl").await;

    let mut gateway = tokio::time::timeout(
        Duration::from_secs(3),
        search_gateway(bound_options(&stub, Ipv4Addr::new(127, 0, 0, 2))),
    )
    .await
    .unwrap()
    .expect("the stub gateway must be found");

    // Both `addr` and `control_url` are public, so a rewritten control URL must stay in the binding.
    gateway.control_url = format!("http://{}/ctl", foreign.http_addr);
    let result = tokio::time::timeout(Duration::from_secs(3), gateway.get_external_ip())
        .await
        .unwrap();

    assert!(result.is_err(), "a control URL outside the binding must be rejected");
    assert!(foreign.paths().is_empty());
}

#[tokio::test]
async fn revocation_between_upnp_fallback_requests_prevents_the_next_send() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let stub = Fixture::start(Ipv4Addr::LOCALHOST, true, "/ctl").await;
    let mut gateway = search_gateway(bound_options(&stub, Ipv4Addr::new(127, 0, 0, 90)))
        .await
        .unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    gateway.control_url = format!("http://{}/ctl", listener.local_addr().unwrap());
    gateway.control_schema.remove("AddAnyPortMapping");
    gateway.control_schema.insert(
        "AddPortMapping".into(),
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
        .into_iter()
        .map(str::to_owned)
        .collect(),
    );
    let active = Arc::new(AtomicBool::new(true));
    let rejected = Arc::new(AtomicUsize::new(0));
    let check_active = active.clone();
    let check_rejected = rejected.clone();
    gateway.request_guard = Some(crate::aio::RequestGuard::new(move || {
        if check_active.load(Ordering::Acquire) {
            Ok(())
        } else {
            check_rejected.fetch_add(1, Ordering::AcqRel);
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "authorization revoked",
            ))
        }
    }));
    let router = tokio::spawn(async move {
        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("the first fallback reaches the router")
            .unwrap();
        read_request(&mut stream).await.unwrap();
        active.store(false, Ordering::Release);
        let body = r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>718</errorCode><errorDescription>ConflictInMappingEntry</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(response.as_bytes()).await.unwrap();
        listener
    });
    let result = gateway
        .add_any_port(
            crate::PortMappingProtocol::UDP,
            "127.0.0.90:45090".parse().unwrap(),
            60,
            "owned",
        )
        .await;
    assert!(result.is_err());
    assert!(
        rejected.load(Ordering::Acquire) > 0,
        "the conflict must reach a newly guarded fallback"
    );
    let listener = router.await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err(),
        "no second logical HTTP request is dispatched"
    );
}

#[tokio::test]
async fn gateway_bound_default_none_keeps_upstream_search() {
    let stub = Fixture::start(Ipv4Addr::LOCALHOST, true, "/ctl").await;
    let options = SearchOptions {
        bind_addr: SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        broadcast_address: stub.ssdp_addr,
        timeout: Some(Duration::from_millis(800)),
        single_search_timeout: Some(Duration::from_millis(200)),
        gateway_ip_version: GatewayIpVersion::V4,
        // Without a binding the responder IP is trusted through `allowed_gateway_ips`.
        allowed_gateway_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        gateway_binding: None,
        request_guard: None,
    };

    let gateway = tokio::time::timeout(Duration::from_secs(3), search_gateway(options))
        .await
        .unwrap()
        .expect("the stub gateway must be found without a binding");
    assert!(gateway.gateway_binding.is_none());
    assert_eq!(gateway.get_external_ip().await.unwrap(), IpAddr::V4(EXTERNAL_IP));
    assert!(stub.paths().iter().any(|path| path.starts_with("/rootDesc.xml")));
}

#[tokio::test]
async fn gateway_bound_ipv6_options_are_unsupported_without_io() {
    let listener = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0)).await.unwrap();

    // `SearchOptions::ipv6` must not be turned into a bound IPv4 search. The listener sits on the
    // port a silent downgrade would have used, so the downgrade would be observed.
    let mut options = SearchOptions::ipv6(1);
    options.broadcast_address =
        SocketAddr::from((Ipv4Addr::new(239, 255, 255, 250), listener.local_addr().unwrap().port()));
    options.gateway_binding = Some(GatewayBinding {
        local_addr: Ipv4Addr::new(127, 0, 0, 2),
        gateway_addr: Ipv4Addr::new(127, 0, 0, 2),
        interface: "lo".to_owned(),
    });

    let result = tokio::time::timeout(Duration::from_secs(2), search_gateway(options))
        .await
        .unwrap();
    assert_unsupported("ipv6 options", result);

    let mut buf = [0u8; 64];
    let received = tokio::time::timeout(Duration::from_millis(200), listener.recv_from(&mut buf)).await;
    assert!(
        received.is_err(),
        "an IPv6 search must not be downgraded to a bound IPv4 one"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn gateway_bound_search_socket_is_pinned_to_device() {
    let local = Ipv4Addr::new(127, 0, 0, 2);
    let binding = GatewayBinding {
        local_addr: local,
        gateway_addr: local,
        interface: "lo".to_owned(),
    };
    let options = options_with(
        binding.clone(),
        SocketAddr::from((Ipv4Addr::new(239, 255, 255, 250), 1900)),
    );

    // The socket the search actually uses must carry both the local address and the device pin.
    let socket = super::search_socket(&options, Some(&binding))
        .await
        .expect("the bound socket must be created");
    let super::SearchSocket::Default(socket) = socket else {
        panic!("expected default socket")
    };
    assert_eq!(socket.local_addr().unwrap().ip(), IpAddr::V4(local));
    let std_socket = socket.into_std().expect("the UDP socket must convert to std");
    let device = socket2::SockRef::from(&std_socket)
        .device()
        .expect("the device pin must be readable")
        .expect("the socket must be pinned to a device");
    let device = device.split(|byte| *byte == 0).next().unwrap_or_default();
    assert_eq!(device, b"lo".as_slice(), "the SSDP socket must be pinned to lo");

    // An unknown device must fail the kernel call instead of being ignored.
    let unknown = GatewayBinding {
        interface: "bindtest0".to_owned(),
        ..binding
    };
    let error = super::search_socket(&options, Some(&unknown))
        .await
        .expect_err("an unknown device must fail");
    assert!(matches!(error, SearchError::IoError(_)), "unexpected error {error:?}");
}

#[tokio::test]
async fn gateway_bound_rejects_unknown_device_without_fallback() {
    // A device description without a WANIPConnection service must not be used.
    let stub = Fixture::start_with_device(
        Ipv4Addr::new(127, 0, 0, 2),
        true,
        r#"<?xml version="1.0" encoding="utf-8"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
<specVersion><major>1</major><minor>0</minor></specVersion>
<device>
<deviceType>urn:schemas-upnp-org:device:Basic:1</deviceType>
<friendlyName>not a gateway</friendlyName>
<manufacturer>stub</manufacturer>
<modelName>stub</modelName>
</device>
</root>"#
            .to_owned(),
    )
    .await;

    let result = tokio::time::timeout(
        Duration::from_secs(3),
        search_gateway(bound_options(&stub, Ipv4Addr::new(127, 0, 0, 2))),
    )
    .await
    .unwrap();

    assert!(
        matches!(result, Err(SearchError::NoResponseWithinTimeout)),
        "a device without the WAN service must be rejected, got {result:?}"
    );
    let paths = stub.paths();
    assert!(!paths.is_empty(), "the device description must have been fetched");
    assert!(
        paths.iter().all(|path| path == "/rootDesc.xml"),
        "nothing beyond the device description may be fetched, got {paths:?}"
    );
}

#[tokio::test]
async fn gateway_bound_soap_rejects_unknown_interface() {
    let local = Ipv4Addr::new(127, 0, 0, 2);
    let stub = Fixture::start(local, true, "/ctl").await;
    let mut gateway = tokio::time::timeout(Duration::from_secs(3), search_gateway(bound_options(&stub, local)))
        .await
        .expect("the bound search must finish")
        .expect("the stub gateway must be found");
    tokio::time::timeout(Duration::from_secs(3), gateway.get_external_ip())
        .await
        .expect("the positive SOAP control must finish")
        .expect("SOAP must work with the real interface");
    let hits = stub.hits().len();
    gateway.gateway_binding.as_mut().unwrap().interface = "bindtest0".to_owned();
    let result = tokio::time::timeout(Duration::from_secs(3), gateway.get_external_ip())
        .await
        .expect("an unknown interface must fail within the deadline");
    assert!(result.is_err(), "SOAP must not fall back to the default interface");
    assert_eq!(stub.hits().len(), hits, "no unbound SOAP request may be sent");
}

#[cfg(feature = "ipv6")]
#[tokio::test]
async fn gateway_bound_ipv6_firewall_search_is_unsupported() {
    let mut options = SearchOptions::ipv6(1);
    options.gateway_binding = Some(GatewayBinding {
        local_addr: Ipv4Addr::new(127, 0, 0, 2),
        gateway_addr: Ipv4Addr::new(127, 0, 0, 2),
        interface: "lo".to_owned(),
    });

    let result = super::search_ipv6_firewall_gateway(options).await;
    assert_unsupported("firewall search", result);
}

#[cfg(feature = "ipv6")]
#[tokio::test]
async fn gateway_bound_hides_ipv6_firewall_helpers() {
    let stub = Fixture::start(Ipv4Addr::new(127, 0, 0, 2), true, "/ctl").await;
    let mut gateway = tokio::time::timeout(
        Duration::from_secs(3),
        search_gateway(bound_options(&stub, Ipv4Addr::new(127, 0, 0, 2))),
    )
    .await
    .unwrap()
    .expect("the stub gateway must be found");

    // The gateway does advertise a firewall service; only the binding must keep the helpers away.
    gateway.ipv6_firewall_control_url = Some("/ctl".to_owned());
    let hits = stub.hits().len();

    assert!(gateway.ipv6_firewall().is_none());
    let client = std::net::SocketAddrV6::new(std::net::Ipv6Addr::LOCALHOST, 1234, 0, 0);
    let errors = [
        gateway
            .add_pinhole(crate::PortMappingProtocol::TCP, client, 3600)
            .await
            .err(),
        gateway.update_pinhole(1, 3600).await.err(),
        gateway.remove_pinhole(1).await.err(),
        gateway.get_firewall_status().await.err(),
    ];
    for error in errors {
        assert!(
            matches!(error, Some(crate::PinholeError::FirewallControlUnavailable)),
            "a bound gateway must refuse pinholes without I/O, got {error:?}"
        );
    }
    assert_eq!(stub.hits().len(), hits, "no firewall request may be sent");
}

#[cfg(feature = "io_sync")]
#[test]
fn gateway_bound_sync_search_is_unsupported_without_io() {
    let listener = std::net::UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0)).unwrap();
    listener.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    let options = SearchOptions {
        bind_addr: SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        broadcast_address: listener.local_addr().unwrap(),
        timeout: Some(Duration::from_millis(200)),
        single_search_timeout: Some(Duration::from_millis(100)),
        gateway_ip_version: GatewayIpVersion::V4,
        allowed_gateway_ips: Vec::new(),
        gateway_binding: Some(GatewayBinding {
            local_addr: Ipv4Addr::new(127, 0, 0, 2),
            gateway_addr: Ipv4Addr::new(127, 0, 0, 2),
            interface: "lo".to_owned(),
        }),
        request_guard: None,
    };

    assert_unsupported("sync search", crate::search::search_gateway(options));

    let mut buf = [0u8; 64];
    assert!(listener.recv_from(&mut buf).is_err(), "no M-SEARCH may be sent");
}

/// Records the mapping scope the tokio layer forwards, without opening any socket.
#[derive(Debug, Default)]
struct ScopeRecordingFactory(Mutex<Vec<Option<u64>>>);

impl ScopeRecordingFactory {
    fn scopes(&self) -> Vec<Option<u64>> {
        self.0.lock().unwrap().clone()
    }
}

impl crate::aio::controlled::Factory for ScopeRecordingFactory {
    fn datagram(
        &self,
        _binding: &GatewayBinding,
        _protocol: crate::aio::controlled::Protocol,
        _purpose: crate::aio::controlled::Purpose,
    ) -> std::io::Result<Box<dyn crate::aio::controlled::Datagram>> {
        Err(std::io::ErrorKind::Unsupported.into())
    }

    fn http<'a>(
        &'a self,
        _binding: &'a GatewayBinding,
        _purpose: crate::aio::controlled::Purpose,
        _request: crate::aio::controlled::HttpRequest,
        scope: Option<u64>,
    ) -> crate::aio::controlled::IoFuture<'a, Vec<u8>> {
        self.0.lock().unwrap().push(scope);
        Box::pin(async { Ok(Vec::new()) })
    }
}

/// A binding for scope plumbing: no socket is ever opened from these checks.
#[cfg(target_os = "linux")]
fn loopback_binding() -> GatewayBinding {
    GatewayBinding {
        local_addr: Ipv4Addr::LOCALHOST,
        gateway_addr: Ipv4Addr::LOCALHOST,
        interface: "lo".into(),
    }
}

#[test]
fn http_scope_missing_for_a_fresh_guard_and_kept_across_clone() {
    use crate::aio::controlled::Purpose;
    use crate::aio::RequestGuard;

    let factory = Arc::new(ScopeRecordingFactory::default());
    assert_eq!(RequestGuard::new(|| Ok(())).http_scope(), None);
    assert_eq!(
        RequestGuard::new(|| Ok(()))
            .with_http_scope(Some(7))
            .with_http_scope(None)
            .http_scope(),
        None
    );

    let guard = RequestGuard::new(|| Ok(()))
        .with_io(factory.clone())
        .with_purpose(Purpose::Cleanup {
            internal_port: 4000,
            external_port: 5000,
            nonce: None,
        })
        .with_http_scope(Some(7));
    let cloned = guard.clone();
    assert_eq!(cloned.http_scope(), Some(7), "Clone must keep the mapping scope");
    assert_eq!(cloned.purpose(), guard.purpose(), "Clone must keep the purpose");
    assert!(cloned.io().is_some(), "Clone must keep the factory");
    assert!(cloned.check().is_ok(), "Clone must keep the request check");
    assert!(
        factory.scopes().is_empty(),
        "a guard must not reach the factory by itself"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn http_scope_post_forwards_the_guard_scope() {
    use crate::aio::{Provider, RequestGuard};

    let binding = loopback_binding();
    let factory = Arc::new(ScopeRecordingFactory::default());
    let guard = RequestGuard::new(|| Ok(()))
        .with_io(factory.clone())
        .with_http_scope(Some(11));
    let url = format!("http://{}/ctl", SocketAddr::from((Ipv4Addr::LOCALHOST, 9)));
    super::Tokio::send_async_guarded(
        &url,
        "\"urn:test#AddPortMapping\"",
        "body",
        Some(&binding),
        Some(&guard),
    )
    .await
    .unwrap();
    assert_eq!(
        factory.scopes(),
        vec![Some(11)],
        "a SOAP POST carries the attempt scope"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn http_scope_discovery_gets_carry_no_scope() {
    use crate::aio::RequestGuard;

    let binding = loopback_binding();
    let factory = Arc::new(ScopeRecordingFactory::default());
    let guard = RequestGuard::new(|| Ok(()))
        .with_io(factory.clone())
        .with_http_scope(Some(11));
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
    // Both discovery reads fail on the empty stub body; only the forwarded scope matters here.
    let _ = super::get_control_urls(&addr, "/rootDesc.xml", &[], Some(&binding), Some(&guard)).await;
    let _ = super::get_control_schemas(&addr, "/wan.xml", Some(&binding), Some(&guard)).await;
    assert_eq!(
        factory.scopes(),
        vec![None, None],
        "a description or schema GET never carries a mapping scope"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn http_scope_default_factory_scope_and_http_are_unsupported() {
    use crate::aio::controlled::{Factory, HttpRequest, Method, Purpose};

    let binding = loopback_binding();
    let factory = RejectControlledFactory::default();
    for expected_external in [None, Some(8080)] {
        let error = factory
            .http_mapping_scope(&binding, expected_external)
            .expect_err("the default must refuse to mint a scope");
        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
    }
    let request = HttpRequest {
        target: SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
        method: Method::Post,
        path_and_query: "/ctl".into(),
        headers: vec![],
        body: vec![],
    };
    let error = factory
        .http(&binding, Purpose::Live, request, Some(11))
        .await
        .expect_err("the default must refuse controlled HTTP");
    assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
}

/// A scope without a factory must fail closed, before the default transport sees the URL.
#[tokio::test]
async fn http_scope_without_factory_is_rejected_before_fallback() {
    use crate::aio::{Provider, RequestGuard};

    // Not a URL at all: the default transport would report a request build error here, never
    // `Unsupported`, so the error below proves the scope check ran before the fallback.
    let url = "not a usable upnp control url";
    let guard = RequestGuard::new(|| Ok(())).with_http_scope(Some(11));
    match super::Tokio::send_async_guarded(url, "action", "body", None, Some(&guard)).await {
        Err(crate::RequestError::IoError(error)) => {
            assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
            assert_eq!(error.to_string(), "a mapping scope requires a controlled HTTP factory");
        }
        other => panic!("a scope without a factory must fail closed, got {other:?}"),
    }
}
