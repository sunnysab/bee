use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::time::Duration;
use std::{fmt, io, sync::Arc};

/// Read-only authorization checked before each logical discovery or control request.
#[derive(Clone)]
pub struct RequestGuard {
    check: Arc<dyn Fn() -> io::Result<()> + Send + Sync>,
    #[cfg(feature = "aio_tokio")]
    io: Option<Arc<dyn crate::aio::controlled::Factory>>,
    #[cfg(feature = "aio_tokio")]
    purpose: crate::aio::controlled::Purpose,
    #[cfg(feature = "aio_tokio")]
    http_scope: Option<u64>,
}

impl RequestGuard {
    /// Creates a guard; `None` preserves the original unguarded behavior.
    pub fn new(check: impl Fn() -> io::Result<()> + Send + Sync + 'static) -> Self {
        Self {
            check: Arc::new(check),
            #[cfg(feature = "aio_tokio")]
            io: None,
            #[cfg(feature = "aio_tokio")]
            purpose: crate::aio::controlled::Purpose::Live,
            #[cfg(feature = "aio_tokio")]
            http_scope: None,
        }
    }

    /// Authorizes one request; an already started request cannot be recalled.
    pub fn check(&self) -> io::Result<()> {
        (self.check)()
    }

    /// Attaches host-controlled I/O without changing the logical request check.
    #[cfg(feature = "aio_tokio")]
    pub fn with_io(mut self, io: Arc<dyn crate::aio::controlled::Factory>) -> Self {
        self.io = Some(io);
        self
    }

    /// Sets caller-reported context, not an authorization capability.
    #[cfg(feature = "aio_tokio")]
    pub fn with_purpose(mut self, purpose: crate::aio::controlled::Purpose) -> Self {
        self.purpose = purpose;
        self
    }

    /// Returns caller-reported context, not an authorization capability.
    #[cfg(feature = "aio_tokio")]
    pub fn purpose(&self) -> crate::aio::controlled::Purpose {
        self.purpose
    }

    /// Returns the optional host-controlled I/O factory.
    #[cfg(feature = "aio_tokio")]
    pub fn io(&self) -> Option<&Arc<dyn crate::aio::controlled::Factory>> {
        self.io.as_ref()
    }

    /// Attaches the host-minted mapping scope of this attempt to its controlled HTTP requests.
    ///
    /// The scope only labels which mapping attempt a request belongs to; it grants nothing. The
    /// host still authorizes every request through the permit, binding, device, namespace and
    /// deadline checks, and it independently mints the scope it will accept.
    #[cfg(feature = "aio_tokio")]
    pub fn with_http_scope(mut self, http_scope: Option<u64>) -> Self {
        self.http_scope = http_scope;
        self
    }

    /// Returns the host-minted mapping scope of this attempt, if any.
    ///
    /// This is a returned label, not an authorization capability.
    #[cfg(feature = "aio_tokio")]
    pub fn http_scope(&self) -> Option<u64> {
        self.http_scope
    }
}

impl fmt::Debug for RequestGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RequestGuard")
    }
}

use crate::GatewayIpVersion;

/// Default timeout for a gateway search.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
/// Timeout for each broadcast response during a gateway search.
#[allow(dead_code)]
pub const RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);
/// Default timeout for a control request to the gateway.
#[allow(dead_code)]
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Default size (in bytes) of an HTTP response body accepted from the gateway.
#[allow(dead_code)]
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// The IPv6 link-local SSDP multicast address `FF02::C`.
pub const IPV6_SSDP_LINK_LOCAL: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x000c);
/// The IPv6 site-local SSDP multicast address `FF05::C`.
pub const IPV6_SSDP_SITE_LOCAL: Ipv6Addr = Ipv6Addr::new(0xff05, 0, 0, 0, 0, 0, 0, 0x000c);

/// Longest interface name Linux accepts (`IFNAMSIZ - 1`).
const MAX_INTERFACE_NAME_LEN: usize = 15;

/// A trusted IPv4 source used to reach one specific gateway.
///
/// The binding pins discovery and control traffic to a local address and to the network device
/// that owns it, so answers from a different device (or from a spoofed responder) are rejected.
/// Only Linux IPv4 is supported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayBinding {
    /// Local IPv4 address every request must leave from. Loopback is allowed for tests.
    pub local_addr: Ipv4Addr,
    /// IPv4 address of the gateway that is allowed to answer.
    pub gateway_addr: Ipv4Addr,
    /// Network device name (for example `eth0`) the sockets are bound to.
    pub interface: String,
}

impl GatewayBinding {
    /// Check the binding is usable. `Err` carries the reason and must be raised before any I/O.
    ///
    /// Public so a caller can reject a binding before it creates any socket.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !cfg!(any(target_os = "linux", windows)) {
            return Err("unsupported gateway binding platform");
        }
        for addr in [self.local_addr, self.gateway_addr] {
            if addr.is_unspecified() || addr.is_multicast() || addr == Ipv4Addr::BROADCAST {
                return Err("a gateway binding needs unicast local and gateway addresses");
            }
        }
        #[cfg(windows)]
        if self.interface.trim().is_empty()
            || self.interface.encode_utf16().count() > 256
            || self.interface.contains(char::is_control)
        {
            return Err("invalid Windows interface name");
        }
        #[cfg(not(windows))]
        let interface = self.interface.as_bytes();
        #[cfg(not(windows))]
        if interface.is_empty()
            || interface.len() > MAX_INTERFACE_NAME_LEN
            || interface.iter().any(|byte| *byte == 0 || *byte == b'/')
            || !self.interface.is_ascii()
        {
            return Err("a gateway binding needs an ASCII interface name of 1 to 15 bytes without NUL or '/'");
        }
        Ok(())
    }
}

/// Gateway search configuration
///
/// SearchOptions::default() should suffice for most situations.
///
/// # Example
/// To customize options, start with `SearchOptions::default()` and assign fields.
/// ```
/// # use std::time::Duration;
/// # use igd_next::SearchOptions;
/// let mut opts = SearchOptions::default();
/// opts.timeout = Some(Duration::from_secs(60));
/// ```
#[non_exhaustive]
pub struct SearchOptions {
    /// Bind address for UDP socket (defaults to all `0.0.0.0`)
    pub bind_addr: SocketAddr,
    /// Broadcast address for discovery packets (defaults to `239.255.255.250:1900`)
    pub broadcast_address: SocketAddr,
    /// Timeout for a search iteration (defaults to 10s)
    pub timeout: Option<Duration>,
    /// Timeout for a single search response (defaults to 5s)
    pub single_search_timeout: Option<Duration>,
    /// Which IP version(s) of gateway to accept during discovery (defaults to `Both`).
    pub gateway_ip_version: GatewayIpVersion,
    /// Extra IP addresses trusted for device and service URLs during discovery.
    /// By default, these URLs must use the SSDP responder's IP address.
    pub allowed_gateway_ips: Vec<IpAddr>,
    /// Optional trusted IPv4 source for discovery and control requests (defaults to `None`).
    ///
    /// When set, the `M-SEARCH` is still sent to [`SearchOptions::broadcast_address`] (by default the
    /// SSDP multicast group), but only an answer from [`GatewayBinding::gateway_addr`] is accepted,
    /// and every HTTP request (description, schema and SOAP) leaves from
    /// [`GatewayBinding::local_addr`] on [`GatewayBinding::interface`]. Device and service URLs are
    /// then trusted only when they point at the bound gateway, regardless of
    /// [`SearchOptions::allowed_gateway_ips`].
    ///
    /// The destination is not rewritten to the gateway because gateways exist that answer only
    /// multicast requests.
    ///
    /// Only the tokio transport on Linux IPv4 honours this; anything else fails instead of being
    /// silently ignored.
    pub gateway_binding: Option<GatewayBinding>,
    /// Per-request authorization, currently supported only by async Tokio discovery.
    /// Other discovery providers must reject this option rather than silently ignore it.
    pub request_guard: Option<RequestGuard>,
}

impl Default for SearchOptions {
    fn default() -> Self {
        Self {
            bind_addr: (IpAddr::from([0, 0, 0, 0]), 0).into(),
            broadcast_address: "239.255.255.250:1900".parse().unwrap(),
            timeout: Some(DEFAULT_TIMEOUT),
            single_search_timeout: Some(RESPONSE_TIMEOUT),
            gateway_ip_version: GatewayIpVersion::Both,
            allowed_gateway_ips: Vec::new(),
            gateway_binding: None,
            request_guard: None,
        }
    }
}

impl SearchOptions {
    /// Build search options for IPv6 SSDP discovery over the link-local scope (`FF02::C`).
    ///
    /// Binds to `[::]:0` and sends the `M-SEARCH` to `[FF02::C]:1900` on the interface identified
    /// by `scope_id` (its zone index such as from `if_nametoindex`, or the `if-addrs` crate). A
    /// scope id is required for link-local multicast because it has no routing.
    ///
    /// A gateway that advertises a link-local `LOCATION` is reached through the interface that
    /// received its SSDP response.
    ///
    /// # Example
    /// ```
    /// # use igd_next::SearchOptions;
    /// let opts = SearchOptions::ipv6(2); // scope id of the LAN interface
    /// ```
    pub fn ipv6(scope_id: u32) -> SearchOptions {
        SearchOptions {
            bind_addr: SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
            broadcast_address: SocketAddr::V6(SocketAddrV6::new(IPV6_SSDP_LINK_LOCAL, 1900, 0, scope_id)),
            ..Default::default()
        }
    }
}
