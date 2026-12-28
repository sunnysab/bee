//! Tokio abstraction for the aio [`Gateway`].

use bytes::Bytes;
use futures::prelude::*;
use http_body_util::{BodyExt, Empty, Full, Limited};
use hyper::header::{CONTENT_LENGTH, CONTENT_TYPE};
use hyper::Request;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use tokio::{net::UdpSocket, time::timeout};

use super::controlled::{Datagram, HttpRequest, Method, Protocol, Purpose};
use super::{Provider, HEADER_NAME, MAX_RESPONSE_SIZE};
#[cfg(feature = "ipv6")]
use crate::aio::Ipv6FirewallGateway;
use crate::common::messages::search_requests;
use crate::common::options::{
    GatewayBinding, DEFAULT_REQUEST_TIMEOUT, DEFAULT_TIMEOUT, MAX_RESPONSE_BYTES, RESPONSE_TIMEOUT,
};
use crate::common::{endpoint, parsing, SearchOptions};
use crate::errors::SearchError;
use crate::{aio::Gateway, RequestError};
use log::debug;

#[cfg(test)]
mod binding_tests;
#[cfg(test)]
mod body_tests;

#[derive(Debug)]
enum SearchSocket {
    Default(UdpSocket),
    Controlled(Box<dyn Datagram>),
}

#[derive(Debug)]
struct ControlledHttpError(std::io::Error);

impl std::fmt::Display for ControlledHttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}
impl std::error::Error for ControlledHttpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}
fn controlled_http_error(error: std::io::Error) -> SearchError {
    SearchError::IoError(std::io::Error::new(error.kind(), ControlledHttpError(error)))
}
fn is_controlled_http_error(error: &SearchError) -> bool {
    matches!(error, SearchError::IoError(e) if e.get_ref().is_some_and(|source| source.is::<ControlledHttpError>()))
}

enum SearchTarget {
    Wan,
    #[cfg(feature = "ipv6")]
    Firewall,
}

struct DiscoveredDevice {
    addr: SocketAddr,
    root_url: String,
    urls: parsing::DeviceUrls,
    control_schema: Option<HashMap<String, Vec<String>>>,
}

/// Tokio provider for the [`Gateway`].
#[derive(Debug, Clone)]
pub struct Tokio;

impl Provider for Tokio {
    async fn send_async_guarded(
        url: &str,
        action: &str,
        body: &str,
        binding: Option<&GatewayBinding>,
        guard: Option<&super::RequestGuard>,
    ) -> Result<String, RequestError> {
        if let Some(guard) = guard {
            guard.check()?;
            if guard.io().is_some() {
                let parsed = url::Url::parse(url).map_err(|_| unsupported("invalid controlled HTTP URL"))?;
                let ip: IpAddr = parsed
                    .host_str()
                    .ok_or_else(|| unsupported("missing HTTP host"))?
                    .parse()
                    .map_err(|_| unsupported("controlled HTTP requires a literal IPv4 address"))?;
                let addr = SocketAddr::new(ip, parsed.port_or_known_default().unwrap_or(0));
                let target = endpoint::target(addr, url).map_err(|_| unsupported("invalid controlled HTTP URL"))?;
                let request = HttpRequest {
                    target: target.addr,
                    method: Method::Post,
                    path_and_query: target.path_and_query,
                    headers: vec![
                        (HEADER_NAME.into(), action.into()),
                        ("Content-Type".into(), "text/xml".into()),
                    ],
                    body: body.as_bytes().to_vec(),
                };
                let bytes = timeout(
                    DEFAULT_REQUEST_TIMEOUT,
                    controlled_request(binding, guard, request, guard.http_scope()),
                )
                .await??;
                return Ok(String::from_utf8(bytes)?);
            }
            // A scope marks a controlled attempt, so the default transport must not serve it.
            if guard.http_scope().is_some() {
                return Err(unsupported("a mapping scope requires a controlled HTTP factory").into());
            }
        }
        Self::send_async_bound(url, action, body, binding).await
    }

    async fn send_async(url: &str, action: &str, body: &str) -> Result<String, RequestError> {
        send_request(url, action, body, None).await
    }

    async fn send_async_bound(
        url: &str,
        action: &str,
        body: &str,
        binding: Option<&GatewayBinding>,
    ) -> Result<String, RequestError> {
        match binding {
            None => send_request(url, action, body, None).await,
            Some(binding) => {
                binding.validate().map_err(unsupported)?;
                send_request(url, action, body, Some(binding)).await
            }
        }
    }
}

/// Report a rejected binding as an I/O error so callers never see it silently ignored.
fn unsupported(reason: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::Unsupported, reason.to_string())
}

/// Build the legacy HTTP connector, sourcing connections from `binding` when it is set.
///
/// Both the source address and the network device belong to the connector, so every request
/// (including pooled connections) keeps the configured context. Bound callers must validate first:
/// `send_async_bound` validates control requests and `discover` validates both discovery GETs.
fn connector(binding: Option<&GatewayBinding>) -> HttpConnector {
    let mut connector = HttpConnector::new();
    if let Some(binding) = binding {
        connector.set_local_address(Some(IpAddr::V4(binding.local_addr)));
        #[cfg(target_os = "linux")]
        connector.set_interface(binding.interface.clone());
    }
    connector
}

/// Read one response body with the configured length limit.
async fn read_body<B>(body: B) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let mut body = Limited::new(body, MAX_RESPONSE_BYTES);
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame?.into_data() {
            bytes.extend_from_slice(&data);
        }
    }
    Ok(bytes)
}

/// Send one control request, sourced from `binding` when one is configured.
async fn send_request(
    url: &str,
    action: &str,
    body: &str,
    binding: Option<&GatewayBinding>,
) -> Result<String, RequestError> {
    // A link-local gateway can only be reached on a specific interface (the address's zone id),
    // which the hyper client cannot carry through a URL, so connect to the scoped address
    // directly via hyper's low-level connection API.
    if let Some((addr, path)) = scoped_link_local_target(url) {
        // A binding is IPv4 only, so it must never fall through to the link-local path.
        if binding.is_some() {
            return Err(unsupported("a gateway binding cannot reach a link-local gateway").into());
        }
        let headers = [(HEADER_NAME, action), ("Content-Type", "text/xml")];
        let send = raw_http_request(addr, "POST", &path, &headers, Some(body.to_string()));
        let bytes = timeout(DEFAULT_REQUEST_TIMEOUT, send).await??;
        return Ok(String::from_utf8(bytes)?);
    }

    #[cfg(windows)]
    if let Some(binding) = binding {
        let parsed = url::Url::parse(url).map_err(|_| unsupported("invalid gateway URL"))?;
        let addr = SocketAddr::new(binding.gateway_addr.into(), parsed.port_or_known_default().unwrap_or(0));
        let target = endpoint::target(addr, url).map_err(|_| unsupported("invalid gateway URL"))?;
        let request = HttpRequest {
            target: target.addr,
            method: Method::Post,
            path_and_query: target.path_and_query,
            headers: vec![
                (HEADER_NAME.into(), action.into()),
                ("Content-Type".into(), "text/xml".into()),
            ],
            body: body.as_bytes().to_vec(),
        };
        let bytes = timeout(DEFAULT_REQUEST_TIMEOUT, bound_http(binding, request)).await??;
        return Ok(String::from_utf8(bytes)?);
    }

    let client = Client::builder(hyper_util::rt::TokioExecutor::new()).build(connector(binding));

    let body = body.to_string();

    let req = Request::builder()
        .uri(url)
        .method("POST")
        .header(HEADER_NAME, action)
        .header(CONTENT_TYPE, "text/xml")
        .header(CONTENT_LENGTH, body.len() as u64)
        .body(body)?;

    let send = async {
        let resp = client.request(req).await?;
        let body = read_body(resp.into_body())
            .await
            .map_err(|e| RequestError::InvalidResponse(format!("could not read response body: {e}")))?;
        let string = String::from_utf8(body)?;
        Ok::<_, RequestError>(string)
    };

    timeout(DEFAULT_REQUEST_TIMEOUT, send).await?
}

/// Search for a gateway with the provided options.
///
/// Controlled discovery requires a valid IPv4 binding and a supporting factory.
pub async fn search_gateway(options: SearchOptions) -> Result<Gateway<Tokio>, SearchError> {
    let gateway_binding = options.gateway_binding.clone();
    let request_guard = options.request_guard.clone();
    let discovered = search_device(options, SearchTarget::Wan).await?;
    let wan = discovered.urls.wan.ok_or(SearchError::InvalidResponse)?;
    let control_schema = discovered.control_schema.ok_or(SearchError::InvalidResponse)?;
    Ok(Gateway {
        addr: discovered.addr,
        root_url: discovered.root_url,
        control_url: wan.control_url,
        control_schema_url: wan.control_schema_url,
        control_schema,
        service_type: wan.service_type,
        #[cfg(feature = "ipv6")]
        ipv6_firewall_control_url: discovered.urls.ipv6_firewall_control_url,
        provider: Tokio,
        gateway_binding,
        request_guard,
    })
}

/// Search for a gateway that exposes an IPv6 firewall service.
///
/// Use `SearchOptions::ipv6(scope_id)` to search over an IPv6 link.
#[cfg(feature = "ipv6")]
pub async fn search_ipv6_firewall_gateway(options: SearchOptions) -> Result<Ipv6FirewallGateway<Tokio>, SearchError> {
    // The firewall handle carries no transport context, so a binding can not be propagated.
    if options.gateway_binding.is_some() || options.request_guard.is_some() {
        return Err(unsupported("the IPv6 firewall search does not support a gateway binding").into());
    }
    let discovered = search_device(options, SearchTarget::Firewall).await?;
    let control_url = discovered
        .urls
        .ipv6_firewall_control_url
        .ok_or(SearchError::InvalidResponse)?;
    Ok(Ipv6FirewallGateway::new(
        discovered.addr,
        discovered.root_url,
        control_url,
    ))
}

async fn search_device(options: SearchOptions, target: SearchTarget) -> Result<DiscoveredDevice, SearchError> {
    let search_timeout = options.timeout.unwrap_or(DEFAULT_TIMEOUT);
    match timeout(search_timeout, discover(options, target)).await {
        Ok(Ok(discovered)) => Ok(discovered),
        Ok(Err(err)) => Err(err),
        Err(_err) => {
            // Timeout
            Err(SearchError::NoResponseWithinTimeout)
        }
    }
}

async fn discover(options: SearchOptions, target: SearchTarget) -> Result<DiscoveredDevice, SearchError> {
    let binding = options.gateway_binding.clone();
    if let Some(binding) = binding.as_ref() {
        binding.validate().map_err(unsupported)?;
        // A binding is IPv4 only: an IPv6 search must not be silently turned into a bound IPv4 one.
        if options.bind_addr.is_ipv6() {
            return Err(unsupported("a gateway binding cannot be combined with an IPv6 search").into());
        }
    }

    // Create socket for future calls
    let mut socket = search_socket(&options, binding.as_ref()).await?;

    // A bound search still sends the standard M-SEARCH to `broadcast_address`. Some gateways (for
    // example RouterOS) answer only the multicast group and ignore a unicast probe, so rewriting
    // the destination would make them undiscoverable. The binding is enforced by the responder
    // filter below, not by the destination address.
    send_search_request(&mut socket, options.broadcast_address, options.request_guard.as_ref()).await?;
    let response_timeout = options.single_search_timeout.unwrap_or(RESPONSE_TIMEOUT);

    // A bound search trusts exactly one gateway, and `allowed_gateway_ips` must not widen it.
    let allowed = match binding.as_ref() {
        Some(binding) => vec![IpAddr::V4(binding.gateway_addr)],
        None => options.allowed_gateway_ips.clone(),
    };

    loop {
        let search_response = receive_search_response(&mut socket);

        // Receive search response
        let (response_body, from) = match timeout(response_timeout, search_response).await {
            Ok(Ok(v)) => v,
            Ok(Err(err)) => {
                if matches!(&socket, SearchSocket::Controlled(_)) {
                    return Err(err);
                }
                debug!("error while receiving broadcast response: {err}");
                continue;
            }
            Err(_) => {
                debug!("timeout while receiving broadcast response");
                continue;
            }
        };

        let (addr, root_url) = match handle_broadcast_resp(&from, &response_body) {
            Ok(v) => v,
            Err(e) => {
                debug!("error handling broadcast response: {}", e);
                continue;
            }
        };

        // Reject an answer from anyone but the bound gateway before making any HTTP request.
        if let Some(binding) = binding.as_ref() {
            let gateway = IpAddr::V4(binding.gateway_addr);
            if from.ip() != gateway || addr.ip() != gateway {
                debug!("skipping bound gateway {addr} answered by {from}");
                continue;
            }
        }

        if endpoint::validate_location(addr, from, &allowed).is_err() {
            debug!("skipping gateway {addr} with an untrusted location");
            continue;
        }

        if !options.gateway_ip_version.accepts(addr.ip()) {
            debug!("skipping gateway {}: not the requested IP version", addr);
            continue;
        }

        let urls = match get_control_urls(
            &addr,
            &root_url,
            &allowed,
            binding.as_ref(),
            options.request_guard.as_ref(),
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                if is_controlled_http_error(&e) {
                    return Err(e);
                }
                debug!("error getting control URLs: {}", e);
                continue;
            }
        };

        let control_schema = match target {
            SearchTarget::Wan => {
                let Some(wan) = urls.wan.as_ref() else {
                    continue;
                };
                match get_control_schemas(
                    &addr,
                    &wan.control_schema_url,
                    binding.as_ref(),
                    options.request_guard.as_ref(),
                )
                .await
                {
                    Ok(schema) => Some(schema),
                    Err(e) => {
                        if is_controlled_http_error(&e) {
                            return Err(e);
                        }
                        debug!("error getting control schemas: {}", e);
                        continue;
                    }
                }
            }
            #[cfg(feature = "ipv6")]
            SearchTarget::Firewall => {
                if urls.ipv6_firewall_control_url.is_none() {
                    continue;
                }
                None
            }
        };

        return Ok(DiscoveredDevice {
            addr,
            root_url,
            urls,
            control_schema,
        });
    }
}

/// Create the SSDP socket, bound to the configured device and local address when a binding is set.
async fn search_socket(options: &SearchOptions, binding: Option<&GatewayBinding>) -> Result<SearchSocket, SearchError> {
    let controlled = options.request_guard.as_ref().filter(|guard| guard.io().is_some());
    let Some(binding) = binding else {
        if controlled.is_some() {
            return Err(unsupported("controlled SSDP requires a gateway binding").into());
        }
        return Ok(SearchSocket::Default(UdpSocket::bind(options.bind_addr).await?));
    };
    binding.validate().map_err(unsupported)?;
    if options.bind_addr.is_ipv6() || (controlled.is_some() && options.broadcast_address.is_ipv6()) {
        return Err(unsupported("a gateway binding cannot be combined with an IPv6 search").into());
    }
    if !options.bind_addr.ip().is_unspecified() && options.bind_addr.ip() != IpAddr::V4(binding.local_addr) {
        return Err(unsupported("the configured bind address contradicts the gateway binding").into());
    }
    if let Some(guard) = controlled {
        guard.check()?;
        if guard.purpose() != Purpose::Live {
            return Err(unsupported("controlled SSDP requires live purpose").into());
        }
        let socket = guard
            .io()
            .expect("factory checked")
            .datagram(binding, Protocol::UpnpSsdp, Purpose::Live)?;
        let local = socket.local_addr()?;
        if local.ip() != IpAddr::V4(binding.local_addr)
            || local.port() == 0
            || (options.bind_addr.port() != 0 && local.port() != options.bind_addr.port())
        {
            return Err(unsupported("controlled SSDP socket contradicts the gateway binding").into());
        }
        return Ok(SearchSocket::Controlled(socket));
    }
    let bind_addr = SocketAddr::new(IpAddr::V4(binding.local_addr), options.bind_addr.port());
    let socket = bound_udp_socket(bind_addr, binding)?;
    Ok(SearchSocket::Default(UdpSocket::from_std(socket)?))
}

/// Bind an SSDP socket to `bind_addr` and pin it to the binding's device.
fn bound_udp_socket(bind_addr: SocketAddr, binding: &GatewayBinding) -> std::io::Result<std::net::UdpSocket> {
    let socket = std::net::UdpSocket::bind(bind_addr)?;
    socket.set_nonblocking(true)?;
    bind_to_device(&socket, &binding.interface)?;
    Ok(socket)
}

/// Pin a socket to `interface`, which only Linux can do.
#[cfg(target_os = "linux")]
fn bind_to_device(socket: &std::net::UdpSocket, interface: &str) -> std::io::Result<()> {
    socket2::SockRef::from(socket).bind_device(Some(interface.as_bytes()))
}

#[cfg(windows)]
fn bind_to_device(socket: &std::net::UdpSocket, interface: &str) -> std::io::Result<()> {
    let IpAddr::V4(local) = socket.local_addr()?.ip() else {
        return Err(std::io::ErrorKind::InvalidInput.into());
    };
    let index = verified_interface(local, interface)?;
    bee_interface::pin_ipv4(socket, index)?;
    socket2::SockRef::from(socket).set_multicast_if_v4(&local)
}

#[cfg(windows)]
fn verified_interface(local: std::net::Ipv4Addr, interface: &str) -> std::io::Result<u32> {
    let owner = bee_interface::windows_ipv4_owner(local)?;
    if owner.name != interface {
        return Err(std::io::ErrorKind::AddrNotAvailable.into());
    }
    owner
        .ipv4_index
        .ok_or_else(|| std::io::ErrorKind::AddrNotAvailable.into())
}

#[cfg(not(any(target_os = "linux", windows)))]
fn bind_to_device(_socket: &std::net::UdpSocket, _interface: &str) -> std::io::Result<()> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

async fn send_search_request(
    socket: &mut SearchSocket,
    addr: SocketAddr,
    guard: Option<&super::RequestGuard>,
) -> Result<(), SearchError> {
    if matches!(&*socket, SearchSocket::Default(_)) && guard.and_then(super::RequestGuard::io).is_some() {
        return Err(unsupported("controlled SSDP cannot use a default socket").into());
    }
    debug!("sending broadcast request to: {addr}");
    let mut sent_any = false;
    let mut last_send_error: Option<std::io::Error> = None;
    for request in search_requests(&addr) {
        if let Some(guard) = guard {
            guard.check()?;
        }
        if let SearchSocket::Controlled(socket) = &*socket {
            let sent = socket.send_to(request.as_bytes(), addr).await?;
            if sent != request.len() {
                return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "partial SSDP datagram").into());
            }
            sent_any = true;
            continue;
        }
        let SearchSocket::Default(socket) = &*socket else {
            unreachable!()
        };
        match socket.send_to(request.as_bytes(), &addr).await {
            Ok(_) => sent_any = true,
            Err(e) => {
                debug!("failed to send search request: {e}");
                last_send_error = Some(e);
            }
        }
    }
    if sent_any {
        Ok(())
    } else {
        Err(last_send_error.expect("at least one send attempt failed").into())
    }
}

async fn receive_search_response(socket: &mut SearchSocket) -> Result<(Vec<u8>, SocketAddr), SearchError> {
    let mut buff = [0u8; MAX_RESPONSE_SIZE];
    let (n, from) = match socket {
        SearchSocket::Default(socket) => socket.recv_from(&mut buff).await?,
        SearchSocket::Controlled(socket) => socket.recv_from(&mut buff).await?,
    };
    if n > buff.len() {
        return Err(
            std::io::Error::new(std::io::ErrorKind::InvalidData, "SSDP datagram exceeds receive buffer").into(),
        );
    }
    debug!("received broadcast response from: {}", from);
    Ok((buff[..n].to_vec(), from))
}

// Handle a UDP response message.
fn handle_broadcast_resp(from: &SocketAddr, data: &[u8]) -> Result<(SocketAddr, String), SearchError> {
    debug!("handling broadcast response from: {}", from);

    // Convert response to text.
    let text = std::str::from_utf8(data).map_err(SearchError::from)?;

    // Parse socket address and path.
    let (addr, root_url) = parsing::parse_search_result(text)?;

    let addr = crate::common::linklocal::apply_response_scope(addr, *from);

    Ok((addr, root_url))
}

async fn descriptor_get(
    target: &endpoint::Endpoint,
    binding: Option<&GatewayBinding>,
    guard: Option<&super::RequestGuard>,
) -> Result<Vec<u8>, SearchError> {
    let resp = if let Some(guard) = guard.filter(|guard| guard.io().is_some()) {
        controlled_request(
            binding,
            guard,
            HttpRequest {
                target: target.addr,
                method: Method::Get,
                path_and_query: target.path_and_query.clone(),
                headers: vec![],
                body: vec![],
            },
            // Discovery never belongs to a mapping attempt: keep a future mapping scope off it.
            None,
        )
        .await
        .map_err(controlled_http_error)?
    } else if let Some(binding) = binding.filter(|_| cfg!(windows)) {
        bound_http(
            binding,
            HttpRequest {
                target: target.addr,
                method: Method::Get,
                path_and_query: target.path_and_query.clone(),
                headers: vec![],
                body: vec![],
            },
        )
        .await
        .map_err(|_| SearchError::InvalidResponse)?
    } else if crate::common::linklocal::is_scoped_link_local(&target.addr) {
        raw_http_request(target.addr, "GET", &target.path_and_query, &[], None)
            .await
            .map_err(|_| SearchError::InvalidResponse)?
    } else {
        let uri = match target.transport_url().parse() {
            Ok(uri) => uri,
            Err(err) => return Err(SearchError::from(err)),
        };

        debug!("requesting gateway descriptor from: {uri}");
        let client: Client<_, Empty<Bytes>> =
            Client::builder(hyper_util::rt::TokioExecutor::new()).build(connector(binding));

        read_body(client.get(uri).await?.into_body())
            .await
            .map_err(|_| SearchError::InvalidResponse)?
    };
    Ok(resp)
}

async fn get_control_urls(
    addr: &SocketAddr,
    path: &str,
    allowed: &[IpAddr],
    binding: Option<&GatewayBinding>,
    guard: Option<&super::RequestGuard>,
) -> Result<parsing::DeviceUrls, SearchError> {
    if let Some(guard) = guard {
        guard.check().map_err(|e| {
            if guard.io().is_some() {
                controlled_http_error(e)
            } else {
                e.into()
            }
        })?;
    }
    let target = endpoint::target(*addr, path)?;
    let resp = descriptor_get(&target, binding, guard).await?;

    debug!("handling control response from: {addr}");
    let mut urls = parsing::parse_device_urls(std::io::Cursor::new(&resp))?;
    endpoint::resolve_device_urls(&mut urls, *addr, path, allowed)?;
    Ok(urls)
}

async fn get_control_schemas(
    addr: &SocketAddr,
    control_schema_url: &str,
    binding: Option<&GatewayBinding>,
    guard: Option<&super::RequestGuard>,
) -> Result<HashMap<String, Vec<String>>, SearchError> {
    if let Some(guard) = guard {
        guard.check().map_err(|e| {
            if guard.io().is_some() {
                controlled_http_error(e)
            } else {
                e.into()
            }
        })?;
    }
    let target = endpoint::target(*addr, control_schema_url)?;
    let resp = descriptor_get(&target, binding, guard).await?;

    debug!("handling schema response from: {addr}");
    let c = std::io::Cursor::new(&resp);
    parsing::parse_schemas(c)
}

fn validate_http_request(request: &HttpRequest) -> std::io::Result<()> {
    let invalid = || std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid controlled HTTP request");
    let path = &request.path_and_query;
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.bytes().any(|b| b <= b' ' || b == 127 || b == b'#')
        || path.parse::<hyper::http::uri::PathAndQuery>().is_err()
    {
        return Err(invalid());
    }
    let mut names = std::collections::HashSet::new();
    for (name, value) in &request.headers {
        let lower = name.to_ascii_lowercase();
        if !matches!(lower.as_str(), "soapaction" | "content-type")
            || !names.insert(lower)
            || value.bytes().any(|b| b < 32 || b == 127)
            || hyper::header::HeaderValue::from_str(value).is_err()
        {
            return Err(invalid());
        }
    }
    Ok(())
}

async fn controlled_request(
    binding: Option<&GatewayBinding>,
    guard: &super::RequestGuard,
    request: HttpRequest,
    scope: Option<u64>,
) -> std::io::Result<Vec<u8>> {
    let binding = binding.ok_or_else(|| unsupported("controlled HTTP requires a gateway binding"))?;
    binding.validate().map_err(unsupported)?;
    if request.target.ip() != IpAddr::V4(binding.gateway_addr) || request.target.port() == 0 {
        return Err(unsupported("controlled HTTP target is outside the binding"));
    }
    validate_http_request(&request)?;
    if matches!(guard.purpose(), Purpose::Cleanup { .. }) {
        let action = request
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(HEADER_NAME))
            .map(|(_, value)| value.trim_matches('"').rsplit('#').next().unwrap_or(""));
        if request.method != Method::Post || !matches!(action, Some("GetGenericPortMappingEntry" | "DeletePortMapping"))
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "HTTP action is not permitted during cleanup",
            ));
        }
    }
    let bytes = guard
        .io()
        .ok_or_else(|| unsupported("controlled HTTP requires a factory"))?
        .http(binding, guard.purpose(), request, scope)
        .await?;
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "HTTP response body is too large",
        ));
    }
    Ok(bytes)
}

/// Speak HTTP/1 over a caller-owned stream, with an absolute deadline covering all I/O.
/// This codec does not authorize the stream, request, target or purpose.
pub async fn http_with_io<S>(
    stream: S,
    request: HttpRequest,
    deadline: tokio::time::Instant,
) -> std::io::Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    validate_http_request(&request)?;
    if !request.target.is_ipv4() || request.target.port() == 0 {
        return Err(unsupported("controlled HTTP requires a literal IPv4 target"));
    }
    tokio::time::timeout_at(deadline, http_exchange(stream, request))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "HTTP request timed out"))?
        .map_err(std::io::Error::other)
}

/// Reach a link-local gateway by connecting directly to its scoped socket address (which a URL
/// cannot carry) and speaking HTTP/1.1 over hyper's low-level connection API.
async fn raw_http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<String>,
) -> Result<Vec<u8>, RequestError> {
    let stream = tokio::net::TcpStream::connect(addr).await?;
    let request = HttpRequest {
        target: addr,
        method: if method == "POST" { Method::Post } else { Method::Get },
        path_and_query: path.to_owned(),
        headers: extra_headers
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect(),
        body: body.unwrap_or_default().into_bytes(),
    };
    http_exchange(stream, request).await
}

// Windows 的 HTTP 请求与 SSDP 使用同一出口，禁止仅凭源地址选择默认路由。
async fn bound_http(binding: &GatewayBinding, request: HttpRequest) -> Result<Vec<u8>, RequestError> {
    #[cfg(windows)]
    {
        if request.target.ip() != IpAddr::V4(binding.gateway_addr) {
            return Err(unsupported("unexpected gateway address").into());
        }
        let index = verified_interface(binding.local_addr, &binding.interface)?;
        let socket = tokio::net::TcpSocket::new_v4()?;
        bee_interface::pin_ipv4(&socket, index)?;
        socket.bind(SocketAddr::new(binding.local_addr.into(), 0))?;
        let stream = socket.connect(request.target).await?;
        if stream.local_addr()?.ip() != IpAddr::V4(binding.local_addr)
            || verified_interface(binding.local_addr, &binding.interface)? != index
        {
            return Err(unsupported("gateway interface changed").into());
        }
        http_exchange(stream, request).await
    }
    #[cfg(not(windows))]
    {
        let _ = (binding, request);
        Err(unsupported("unsupported gateway transport").into())
    }
}

async fn http_exchange<S>(stream: S, request: HttpRequest) -> Result<Vec<u8>, RequestError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    use hyper::header::{CONNECTION, HOST};
    use std::task::Poll;

    let host = crate::common::linklocal::host_without_zone(&request.target);
    let io = hyper_util::rt::TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;

    let mut builder = Request::builder()
        .method(match request.method {
            Method::Get => "GET",
            Method::Post => "POST",
        })
        .uri(&request.path_and_query)
        .header(HOST, host)
        .header(CONNECTION, "close")
        .header(CONTENT_LENGTH, request.body.len() as u64);
    for (name, value) in &request.headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    let req = builder.body(Full::new(Bytes::from(request.body)))?;

    let request = async move {
        let resp = sender.send_request(req).await?;
        let bytes = read_body(resp.into_body())
            .await
            .map_err(|e| RequestError::InvalidResponse(format!("could not read response body: {e}")))?;
        Ok::<Vec<u8>, RequestError>(bytes)
    };

    let mut request = std::pin::pin!(request);
    let mut conn = std::pin::pin!(conn);
    let mut conn_done = false;

    futures::future::poll_fn(move |cx| {
        if !conn_done {
            match conn.as_mut().poll(cx) {
                Poll::Ready(Err(e)) => return Poll::Ready(Err(RequestError::HyperError(e))),
                Poll::Ready(Ok(())) => conn_done = true,
                Poll::Pending => {}
            }
        }
        request.as_mut().poll(cx)
    })
    .await
}

/// If `url` targets a scoped IPv6 link-local address, return that address (with its zone id) and the
/// request path. A normal URL is served by the regular hyper client, so this returns `None`.
fn scoped_link_local_target(url: &str) -> Option<(SocketAddr, String)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    let addr: SocketAddr = authority.parse().ok()?;
    crate::common::linklocal::is_scoped_link_local(&addr).then_some((addr, path))
}
