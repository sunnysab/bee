//! Host-provided transports for controlled mapping requests.

use std::{future::Future, io, net::SocketAddr, pin::Pin};

use xmltree::{Element, XMLNode};

use crate::common::parsing::parse_limited_xml;
use crate::GatewayBinding;

/// HTTP/1 codec for a caller-owned stream; it performs no authorization or connection.
#[cfg(feature = "aio_tokio")]
pub use super::tokio::http_with_io;

/// A cancellable I/O operation owned by its caller.
pub type IoFuture<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

/// Gateway protocol using the datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// Port Control Protocol.
    Pcp,
    /// NAT Port Mapping Protocol.
    NatPmp,
    /// UPnP SSDP discovery over an unconnected controlled datagram.
    UpnpSsdp,
}

/// Scope of a datagram's use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// Probe, create, or renew while the host permits live operations.
    Live,
    /// Bounded ownership queries and deletion of the specified lease when the host permits cleanup.
    Cleanup {
        /// Internal port of the owned lease.
        internal_port: u16,
        /// Granted external port.
        external_port: u16,
        /// PCP mapping nonce, absent for NAT-PMP.
        nonce: Option<[u8; 12]>,
    },
}

/// One exclusively owned datagram; implementations enforce the actual socket, peer and bytes.
///
/// `recv` must reject truncated datagrams, and return at most the supplied buffer length.
/// `connect` must not transmit data. No operation may silently replace or rebind the socket.
pub trait Datagram: std::fmt::Debug + Send + Sync {
    /// Stable local provenance metadata in this factory's private domain, not a secret,
    /// authorization, or wire value. The default `None` provides no origin validation.
    fn mapping_scope(&self) -> Option<u64> {
        None
    }

    /// Actual local socket address.
    fn local_addr(&self) -> io::Result<SocketAddr>;
    /// Connect to the checked peer without sending.
    fn connect(&self, target: SocketAddr) -> io::Result<()>;
    /// Send a complete datagram after checking the actual bytes and peer.
    fn send<'a>(&'a self, bytes: &'a [u8]) -> IoFuture<'a, usize>;
    /// Receive from the connected peer, rejecting truncation.
    fn recv<'a>(&'a self, bytes: &'a mut [u8]) -> IoFuture<'a, usize>;
    /// Send to an explicit destination without connecting the socket.
    fn send_to<'a>(&'a self, _bytes: &'a [u8], _target: SocketAddr) -> IoFuture<'a, usize> {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }
    /// Receive an unconnected datagram and its source; reject truncation.
    fn recv_from<'a>(&'a self, _bytes: &'a mut [u8]) -> IoFuture<'a, (usize, SocketAddr)> {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }
}

/// HTTP method supported by the controlled transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// Fetch a device description or schema.
    Get,
    /// Send a SOAP action.
    Post,
}

/// Owned HTTP request metadata; this is not authorization.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    /// Literal destination.
    pub target: SocketAddr,
    /// Request method.
    pub method: Method,
    /// Origin-form path and optional query.
    pub path_and_query: String,
    /// Additional SOAPAction and Content-Type headers.
    pub headers: Vec<(String, String)>,
    /// Request body.
    pub body: Vec<u8>,
}

/// Creates an owned checked socket; this interface is plumbing, not host authorization.
///
/// The implementation must enforce binding, target, bytes, lifetime and purpose at I/O time.
pub trait Factory: std::fmt::Debug + Send + Sync {
    /// Create a socket for precisely this binding, protocol and purpose.
    fn datagram(&self, binding: &GatewayBinding, protocol: Protocol, purpose: Purpose)
        -> io::Result<Box<dyn Datagram>>;

    /// Create a datagram with optional mapping provenance.
    ///
    /// The legacy default ignores `scope` and performs no origin validation; it is not a
    /// secure fallback. A host enforcing provenance must override this method, reject missing
    /// cleanup scopes and reject scopes supplied for live requests. Wrappers must forward this
    /// method and `Datagram::mapping_scope` to preserve provenance.
    fn datagram_scoped(
        &self,
        binding: &GatewayBinding,
        protocol: Protocol,
        purpose: Purpose,
        _scope: Option<u64>,
    ) -> io::Result<Box<dyn Datagram>> {
        self.datagram(binding, protocol, purpose)
    }

    /// Mint the mapping scope for one mapping attempt, or report why it cannot be minted.
    ///
    /// The scope is a host-owned correlation label, not an authorization capability; the
    /// implementation re-checks the permit, binding, device, namespace and deadline each time a
    /// scope is used. `expected_external` selects the kind of attempt: `None` is a first creation,
    /// `Some(port)` is a renewal or a rebuild on that port.
    ///
    /// The three results are distinct and must not be collapsed:
    /// - `Ok(Some(scope))` is the only result that allows a controlled `Post`;
    /// - `Ok(None)` means this implementation supports scopes but found no confirmed anchor for
    ///   `expected_external`; an implementation must never return it for `None`;
    /// - `Err` is a refusal (the default is `Unsupported`) and must not be read as "no anchor".
    fn http_mapping_scope(
        &self,
        _binding: &GatewayBinding,
        _expected_external: Option<u16>,
    ) -> io::Result<Option<u64>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "controlled mapping scopes are not supported",
        ))
    }

    /// Execute one HTTP request without fallback; dropping the future cancels its I/O.
    ///
    /// `scope` is the mapping scope this factory minted for the attempt, or `None` for a
    /// discovery request that belongs to no attempt. The default refuses every request, so a
    /// factory that cannot enforce `scope` fails closed instead of silently ignoring it.
    fn http<'a>(
        &'a self,
        _binding: &'a GatewayBinding,
        _purpose: Purpose,
        _request: HttpRequest,
        _scope: Option<u64>,
    ) -> IoFuture<'a, Vec<u8>> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "controlled HTTP is not supported",
            ))
        })
    }
}

/// Why a bounded SOAP message could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SoapError {
    /// Not one bounded Envelope/Body/action message, or an argument that appears twice.
    Invalid,
    /// The gateway answered with a UPnP fault carrying this `errorCode`.
    Fault(u16),
}

/// The single action of one decoded SOAP body and the text of its arguments.
///
/// This is a decoded message, not an authorization decision or a proof of ownership.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoapMessage {
    action: String,
    fields: Vec<(String, String)>,
}

impl SoapMessage {
    /// Local name of the action element, without its namespace prefix.
    pub fn action(&self) -> &str {
        &self.action
    }

    /// Decoded text of one argument, or `None` when the action does not carry it.
    ///
    /// # Errors
    /// [`SoapError::Invalid`] when the argument appears more than once: an ambiguous value must
    /// never be resolved by picking one of them.
    pub fn field(&self, name: &str) -> Result<Option<&str>, SoapError> {
        let mut found = self.fields.iter().filter(|field| field.0 == name);
        let value = found.next().map(|(_, value)| value.as_str());
        if found.next().is_some() {
            return Err(SoapError::Invalid);
        }
        Ok(value)
    }
}

fn arguments(element: &Element) -> impl Iterator<Item = &Element> {
    element.children.iter().filter_map(|child| child.as_element())
}

// One bounded Envelope/Body/action message; the shared parser keeps the size and depth limits.
fn bounded(body: &[u8], expected: Option<&str>) -> Result<SoapMessage, SoapError> {
    let root = parse_limited_xml(body).map_err(|_| SoapError::Invalid)?;
    if root.name != "Envelope" {
        return Err(SoapError::Invalid);
    }
    let mut bodies = arguments(&root).filter(|element| element.name == "Body");
    let envelope = bodies.next().ok_or(SoapError::Invalid)?;
    if bodies.next().is_some() {
        return Err(SoapError::Invalid);
    }
    let mut actions = arguments(envelope);
    let action = actions.next().ok_or(SoapError::Invalid)?;
    if actions.next().is_some() {
        return Err(SoapError::Invalid);
    }
    if action.name == "Fault" {
        let code = action
            .get_child("detail")
            .and_then(|detail| detail.get_child("UPnPError"))
            .and_then(|error| error.get_child("errorCode"))
            .and_then(|code| code.get_text())
            .and_then(|text| text.trim().parse::<u16>().ok())
            .ok_or(SoapError::Invalid)?;
        return Err(SoapError::Fault(code));
    }
    if expected.is_some_and(|name| name != action.name) {
        return Err(SoapError::Invalid);
    }
    let mut fields = Vec::new();
    for field in arguments(action) {
        let mut text = String::new();
        for child in &field.children {
            match child {
                // Entities are already decoded: concatenate every text run of the value.
                XMLNode::Text(part) => text.push_str(part),
                _ => return Err(SoapError::Invalid),
            }
        }
        fields.push((field.name.clone(), text));
    }
    Ok(SoapMessage {
        action: action.name.clone(),
        fields,
    })
}

/// Decode one bounded SOAP request and the name of its action.
///
/// The caller still owns every authorization and ownership decision; decoding proves nothing.
///
/// # Errors
/// [`SoapError::Invalid`] when the body is outside the bounded single-action subset, when an
/// argument is ambiguous, or when it is a fault rather than a request.
pub fn inspect_soap_request(body: &[u8]) -> Result<SoapMessage, SoapError> {
    bounded(body, None)
}

/// Decode one bounded SOAP reply that must carry exactly `action`.
///
/// # Errors
/// [`SoapError::Fault`] carries the gateway's own `errorCode`; [`SoapError::Invalid`] means the
/// reply is outside the bounded subset, named another action, or repeated an argument.
pub fn inspect_soap_response(body: &[u8], action: &str) -> Result<SoapMessage, SoapError> {
    bounded(body, Some(action))
}

#[cfg(test)]
mod soap_tests {
    use super::*;

    fn envelope(action: &str, arguments: &str) -> Vec<u8> {
        format!(
            "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><u:{action} xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">{arguments}</u:{action}></s:Body></s:Envelope>"
        )
        .into_bytes()
    }

    #[test]
    fn soap_arguments_are_decoded_and_repeated_ones_are_refused() {
        let body = envelope(
            "AddPortMapping",
            "<NewPortMappingDescription>pm-a&amp;b</NewPortMappingDescription><NewExternalPort>49152</NewExternalPort>",
        );
        let message = inspect_soap_request(&body).expect("a bounded request is decoded");
        assert_eq!(message.action(), "AddPortMapping");
        // The entity is decoded, so the compared value is the gateway's text, not the wire bytes.
        assert_eq!(message.field("NewPortMappingDescription").unwrap(), Some("pm-a&b"));
        assert_eq!(message.field("NewExternalPort").unwrap(), Some("49152"));
        assert_eq!(message.field("NewPortMappingIndex").unwrap(), None);
        let repeated = envelope(
            "AddPortMapping",
            "<NewExternalPort>1</NewExternalPort><NewExternalPort>2</NewExternalPort>",
        );
        let message = inspect_soap_request(&repeated).expect("shape is still valid");
        assert_eq!(
            message.field("NewExternalPort"),
            Err(SoapError::Invalid),
            "a repeated argument must not be resolved by picking one"
        );
    }

    #[test]
    fn soap_faults_report_their_error_code() {
        let fault = b"<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><s:Fault><faultcode>s:Client</faultcode><detail><UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\"><errorCode>718</errorCode><errorDescription>ConflictInMappingEntry</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>";
        assert_eq!(
            inspect_soap_response(fault, "AddAnyPortMappingResponse"),
            Err(SoapError::Fault(718))
        );
        // A fault without a decodable code is outside the bounded subset, not a success.
        let unnamed = b"<Envelope><Body><Fault><detail><UPnPError><errorCode>many</errorCode></UPnPError></detail></Fault></Body></Envelope>";
        assert_eq!(
            inspect_soap_response(unnamed, "AddPortMappingResponse"),
            Err(SoapError::Invalid)
        );
    }

    #[test]
    fn soap_shape_size_and_action_limits_are_enforced() {
        let reply = envelope("AddAnyPortMappingResponse", "<NewReservedPort>49152</NewReservedPort>");
        let message = inspect_soap_response(&reply, "AddAnyPortMappingResponse").unwrap();
        assert_eq!(message.field("NewReservedPort").unwrap(), Some("49152"));
        // Another action name is a refusal, never a tolerated neighbour.
        assert_eq!(
            inspect_soap_response(&reply, "AddPortMappingResponse"),
            Err(SoapError::Invalid)
        );
        // Two Body actions, a nested argument, or a non-envelope root are refusals.
        for body in [
            b"<Envelope><Body><A/><B/></Body></Envelope>".as_slice(),
            b"<Envelope><Body><A/></Body><Body><A/></Body></Envelope>".as_slice(),
            b"<Envelope><Body><AddPortMapping><Nested><Value>1</Value></Nested></AddPortMapping></Body></Envelope>"
                .as_slice(),
            b"<Device><Body><A/></Body></Device>".as_slice(),
            b"<Envelope><Body></Body></Envelope>".as_slice(),
        ] {
            assert_eq!(inspect_soap_request(body), Err(SoapError::Invalid));
        }
        // The shared parser keeps its size limit.
        let oversized = format!("<Envelope><Body><A>{}</A></Body></Envelope>", "x".repeat(1024 * 1024));
        assert_eq!(inspect_soap_request(oversized.as_bytes()), Err(SoapError::Invalid));
        // The same parser keeps its depth limit.
        let deep = format!(
            "<Envelope><Body>{}{}</Body></Envelope>",
            "<A>".repeat(80),
            "</A>".repeat(80)
        );
        assert_eq!(inspect_soap_request(deep.as_bytes()), Err(SoapError::Invalid));
    }
}
