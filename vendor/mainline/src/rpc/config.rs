use std::{
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};

use super::{ServerSettings, DEFAULT_REQUEST_TIMEOUT};

#[derive(Debug, Clone)]
/// Dht Configurations
pub struct Config {
    /// Bootstrap nodes
    ///
    /// Defaults to [super::DEFAULT_BOOTSTRAP_NODES]
    pub bootstrap: Option<Vec<SocketAddrV4>>,
    /// Explicit port to listen on.
    ///
    /// Defaults to None
    pub port: Option<u16>,
    /// UDP socket request timeout duration.
    ///
    /// The longer this duration is, the longer queries take until they are deemeed "done".
    /// The shortet this duration is, the more responses from busy nodes we miss out on,
    /// which affects the accuracy of queries trying to find closest nodes to a target.
    ///
    /// Defaults to [DEFAULT_REQUEST_TIMEOUT]
    pub request_timeout: Duration,
    /// Server to respond to incoming Requests
    pub server_settings: ServerSettings,
    /// Whether or not to start in server mode from the get go.
    ///
    /// Defaults to false where it will run in [Adaptive mode](https://github.com/pubky/mainline?tab=readme-ov-file#adaptive-mode).
    pub server_mode: bool,
    /// Whether or not to always run as a read-only client.
    ///
    /// A client-only node keeps querying the network, but it never answers unsolicited
    /// requests and never switches to server mode on its own, not even in
    /// [Adaptive mode](https://github.com/pubky/mainline?tab=readme-ov-file#adaptive-mode).
    ///
    /// Takes precedence over [Self::server_mode].
    ///
    /// Defaults to false.
    pub client_only: bool,
    /// A known public IPv4 address for this node to generate
    /// a secure node Id from according to [BEP_0042](https://www.bittorrent.org/beps/bep_0042.html)
    ///
    /// Defaults to None, where we depend on suggestions from responding nodes.
    pub public_ip: Option<Ipv4Addr>,
    /// Address to bind to.
    ///
    /// Defaults to 0.0.0.0 (all interfaces)
    pub bind_address: Option<Ipv4Addr>,
    /// Optional filter for outbound request targets.
    ///
    /// A target the filter refuses is neither sent a request nor registered as inflight, so a
    /// poisoned routing table cannot make this node probe an address the caller disallows. It
    /// applies to every outbound request (ping, GET and PUT) and to nothing else.
    ///
    /// Defaults to None, which sends to every target like before.
    pub request_filter: Option<fn(SocketAddrV4) -> bool>,
    /// Optional nonblocking fence checked before every outbound request. Defaults to None.
    pub request_guard: Option<super::RequestGuard>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bootstrap: None,
            port: None,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            server_settings: Default::default(),
            server_mode: false,
            client_only: false,
            public_ip: None,
            bind_address: None,
            request_filter: None,
            request_guard: None,
        }
    }
}

impl Config {
    /// The server mode actually used, where [Self::client_only] always wins.
    pub(crate) fn effective_server_mode(&self) -> bool {
        self.server_mode && !self.client_only
    }
}
