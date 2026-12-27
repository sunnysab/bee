//! UDP socket layer managing incoming/outgoing requests and responses.

mod inflight_requests;
mod io;
use crate::common::{ErrorSpecific, Id, Message, MessageType, RequestSpecific, ResponseSpecific};
use inflight_requests::InflightRequests;
pub use io::DatagramIo;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};
use tracing::{debug, trace, warn};

use super::client_limits;
use super::config::Config;

const VERSION: [u8; 4] = [82, 83, 0, 5]; // "RS" version 05
const MTU: usize = 2048;

pub const DEFAULT_PORT: u16 = 6881;
/// Default request timeout before abandoning an inflight request to a non-responding node.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_millis(2000); // 2 seconds

pub const READ_TIMEOUT: Duration = Duration::from_millis(50);

/// Cleanup interval for expired inflight requests to avoid overhead on every recv
const INFLIGHT_CLEANUP_INTERVAL: Duration = Duration::from_millis(200);

/// Refill freeze used by the test hooks, so budget assertions never depend on the wall clock.
#[cfg(test)]
const TEST_REFILL_FREEZE: Duration = Duration::from_secs(60);

#[derive(Debug)]
enum Socket {
    Default(UdpSocket),
    Controlled(Box<dyn DatagramIo>),
}

impl Socket {
    fn recv_from(&mut self, buffer: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        match self {
            Self::Default(socket) => socket.recv_from(buffer),
            Self::Controlled(socket) => socket.recv_from(buffer),
        }
    }
    fn send_to(&mut self, bytes: &[u8], target: SocketAddr) -> std::io::Result<usize> {
        match self {
            Self::Default(socket) => socket.send_to(bytes, target),
            Self::Controlled(socket) => socket.send_to(bytes, target),
        }
    }
    fn check_target(&self, target: SocketAddr) -> std::io::Result<()> {
        match self {
            Self::Default(_) => Ok(()),
            Self::Controlled(socket) => socket.check_target(target),
        }
    }
    #[cfg(test)]
    fn write_timeout(&self) -> std::io::Result<Option<Duration>> {
        match self {
            Self::Default(socket) => socket.write_timeout(),
            Self::Controlled(_) => Err(std::io::Error::new(ErrorKind::Unsupported, "controlled socket timeout")),
        }
    }
}

/// A UdpSocket wrapper that formats and correlates DHT requests and responses.
#[derive(Debug)]
pub struct KrpcSocket {
    next_tid: u32,
    socket: Socket,
    pub(crate) server_mode: bool,
    inflight_requests: InflightRequests,
    last_cleanup: Instant,
    local_addr: SocketAddr,
    /// Outbound request budget; present only on explicit client-only sockets.
    request_budget: Option<RequestBudget>,
    /// Target of the iterative query currently driving this socket, if any.
    /// Requests sent while it is set are tagged so cancelling that query can drop them.
    scope: Option<Id>,
    /// Outbound target filter, checked before a request is sent or registered.
    request_filter: Option<fn(SocketAddr) -> bool>,
    request_guard: Option<super::RequestGuard>,
    // poll_interval: Duration,
}

impl KrpcSocket {
    #[cfg(test)]
    pub(crate) fn new(config: &Config) -> Result<Self, std::io::Error> {
        Self::new_inner(config, None)
    }

    pub(crate) fn validate_io(config: &Config, io: &dyn DatagramIo) -> std::io::Result<SocketAddr> {
        let address = match io.local_addr()? {
            address
                if !address.ip().is_unspecified()
                    && address.ip().to_canonical() == address.ip()
                    && address.port() != 0 =>
            {
                address
            }
            _ => {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidInput,
                    "controlled I/O needs a bound unicast address",
                ))
            }
        };
        if !config.client_only
            || config.bootstrap.is_none()
            || config.bind_address.is_some_and(|ip| ip != address.ip())
            || config.port.is_some_and(|port| port != address.port())
        {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                "controlled I/O configuration mismatch",
            ));
        }
        Ok(address)
    }

    pub(crate) fn new_inner(config: &Config, io: Option<Box<dyn DatagramIo>>) -> Result<Self, std::io::Error> {
        let request_timeout = config.request_timeout;
        let (socket, local_addr) = if let Some(io) = io {
            let address = Self::validate_io(config, io.as_ref())?;
            (Socket::Controlled(io), address)
        } else {
            let port = config.port;
            let bind_addr = config.bind_address.unwrap_or(Ipv4Addr::UNSPECIFIED.into());

            let socket = if let Some(port) = port {
                UdpSocket::bind(SocketAddr::from((bind_addr, port)))?
            } else {
                match UdpSocket::bind(SocketAddr::from((bind_addr, DEFAULT_PORT))) {
                    Ok(socket) => Ok(socket),
                    Err(_) => UdpSocket::bind(SocketAddr::from((bind_addr, 0))),
                }?
            };

            socket.set_read_timeout(Some(READ_TIMEOUT))?;

            if config.client_only {
                // A bounded write timeout keeps a blocked send from stalling the tick loop.
                socket.set_write_timeout(Some(client_limits::WRITE_TIMEOUT))?;
            }

            let local_addr = socket.local_addr()?;

            (Socket::Default(socket), local_addr)
        };

        Ok(Self {
            socket,
            next_tid: 0,
            server_mode: config.effective_server_mode(),
            inflight_requests: InflightRequests::new(request_timeout),
            last_cleanup: Instant::now(),
            local_addr,
            request_budget: config.client_only.then(RequestBudget::new),
            scope: None,
            request_filter: config.request_filter,
            request_guard: config.request_guard.clone(),
        })
    }

    #[cfg(test)]
    pub(crate) fn server() -> Result<Self, std::io::Error> {
        Self::new(&Config {
            server_mode: true,
            bind_address: Some(Ipv4Addr::LOCALHOST.into()),
            ..Default::default()
        })
    }

    #[cfg(test)]
    pub(crate) fn client() -> Result<Self, std::io::Error> {
        Self::new(&Config {
            bind_address: Some(Ipv4Addr::LOCALHOST.into()),
            ..Default::default()
        })
    }

    /// Test hook: empty the outbound token bucket and freeze refills for a minute.
    #[cfg(test)]
    pub(crate) fn drain_request_budget(&mut self) {
        if let Some(budget) = self.request_budget.as_mut() {
            budget.tokens = 0;
            budget.next_refill = Instant::now() + TEST_REFILL_FREEZE;
        }
    }

    /// Test hook: add exactly `tokens` outbound credits, with refills frozen for a minute.
    #[cfg(test)]
    pub(crate) fn grant_request_credit(&mut self, tokens: u32) {
        if let Some(budget) = self.request_budget.as_mut() {
            budget.tokens = budget.tokens.saturating_add(tokens);
            budget.next_refill = Instant::now() + TEST_REFILL_FREEZE;
        }
    }

    // === Getters ===

    /// Returns the address the server is listening to.
    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    // === Public Methods ===

    /// Returns true if this message's transaction_id is still inflight
    pub fn inflight(&self, transaction_id: u32) -> bool {
        self.inflight_requests.contains(transaction_id)
    }

    /// Tag the requests sent until the next call with the iterative query for `scope`.
    ///
    /// `Some(target)` and the following `None` are a pair: only the statements between them may
    /// run while the tag is set, because every request sent in that window is attributed to
    /// `target` and would be dropped by [`Self::cancel_scope`].
    pub(crate) fn set_scope(&mut self, scope: Option<Id>) {
        self.scope = scope;
    }

    /// Drop every request the query for `target` still has inflight.
    pub(crate) fn cancel_scope(&mut self, target: Id) {
        self.inflight_requests.remove_scope(target);
    }

    /// Drop one inflight request, e.g. because its PUT query was cancelled.
    pub(crate) fn forget(&mut self, transaction_id: u32) {
        self.inflight_requests.forget(transaction_id);
    }

    /// Send a request to the given address and return the transaction_id.
    ///
    /// Kept for callers that cannot act on a refusal. A strict socket may refuse the send, and
    /// the returned id is then an unregistered transaction id (a hole in the tid sequence), so
    /// the caller must treat it as done immediately. In-crate query and ping code uses
    /// [`Self::try_request`] instead.
    pub fn request(&mut self, address: SocketAddr, request: RequestSpecific) -> u32 {
        match self.try_request(address, request) {
            Some(tid) => tid,
            None => self.tid(),
        }
    }

    /// Send a request to the given address, returning its transaction id.
    ///
    /// Returns `None` when the target or budget is refused, or when controlled I/O fails or reports
    /// a partial send. No such request remains registered as inflight; a provider reporting a
    /// partial send may already have dispatched bytes. Default UDP send errors keep their legacy
    /// registered transaction and return its id.
    pub(crate) fn try_request(&mut self, address: SocketAddr, request: RequestSpecific) -> Option<u32> {
        if self.request_guard.as_ref().is_some_and(|guard| !(guard.0)()) {
            return None;
        }
        if address.is_ipv6() != self.local_addr.is_ipv6() || address.ip().to_canonical() != address.ip() {
            return None;
        }
        if self.request_filter.is_some_and(|filter| !filter(address)) {
            trace!(
                context = "socket_validation",
                message = "Request target refused by the request filter"
            );
            return None;
        }

        if self.socket.check_target(address).is_err() {
            return None;
        }

        let message = self.request_message(request);
        trace!(context = "socket_message_sending", message = ?message);

        let tid = message.transaction_id;

        if self.request_budget.is_some() && !self.admit_request() {
            return None;
        }

        self.inflight_requests.add(tid, address);
        if let Some(scope) = self.scope {
            self.inflight_requests.tag(tid, scope);
        }
        if let Err(error) = self.send(address, message) {
            debug!(?error, "Error sending request message");
            if matches!(self.socket, Socket::Controlled(_)) {
                self.inflight_requests.forget(tid);
                return None;
            }
        }
        Some(tid)
    }

    /// Send a response to the given address.
    pub fn response(&mut self, address: SocketAddr, transaction_id: u32, response: ResponseSpecific) {
        let message = self.response_message(MessageType::Response(response), address, transaction_id);
        trace!(context = "socket_message_sending", message = ?message);
        let _ = self.send(address, message).map_err(|e| {
            debug!(?e, "Error sending response message");
        });
    }

    /// Send an error to the given address.
    pub fn error(&mut self, address: SocketAddr, transaction_id: u32, error: ErrorSpecific) {
        let message = self.response_message(MessageType::Error(error), address, transaction_id);
        let _ = self.send(address, message).map_err(|e| {
            debug!(?e, "Error sending error message");
        });
    }

    /// Receives a single krpc message on the socket.
    /// On success, returns the dht message and the origin.
    pub fn recv_from(&mut self) -> Option<(Message, SocketAddr)> {
        let mut buf = [0u8; MTU];

        let now = Instant::now();
        if now.duration_since(self.last_cleanup) > INFLIGHT_CLEANUP_INTERVAL {
            self.last_cleanup = now;
            self.inflight_requests.cleanup();
        }

        match self.socket.recv_from(&mut buf) {
            Ok((amt, from)) if amt <= buf.len() => {
                if from.is_ipv6() != self.local_addr.is_ipv6() || from.ip().to_canonical() != from.ip() {
                    return None;
                }
                let bytes = &buf[..amt];

                if from.port() == 0 {
                    trace!(context = "socket_validation", message = "Response from port 0");
                    return None;
                }

                match Message::from_bytes(bytes) {
                    Ok(message) => {
                        let should_return = match message.message_type {
                            MessageType::Request(_) => {
                                trace!(
                                    context = "socket_message_receiving",
                                    ?message,
                                    ?from,
                                    "Received request message"
                                );
                                true
                            }
                            MessageType::Response(_) => {
                                trace!(
                                    context = "socket_message_receiving",
                                    ?message,
                                    ?from,
                                    "Received response message"
                                );
                                self.is_expected_response(&message, &from)
                            }
                            MessageType::Error(_) => {
                                trace!(
                                    context = "socket_message_receiving",
                                    ?message,
                                    ?from,
                                    "Received error message"
                                );
                                self.is_expected_response(&message, &from)
                            }
                        };

                        if should_return {
                            return Some((message, from));
                        }
                    }
                    Err(error) => {
                        trace!(
                            context = "socket_error",
                            ?error,
                            ?from,
                            message = ?String::from_utf8_lossy(bytes),
                            "Received invalid Bencode message."
                        );
                    }
                }
            }
            Ok((_, _)) => {
                warn!("Datagram provider reported a length larger than the buffer");
            }
            Err(error) => match error.kind() {
                ErrorKind::WouldBlock => {}
                _ => {
                    warn!("IO error {error}")
                }
            },
        }

        None
    }

    // === Private Methods ===

    /// Strict client-only admission: global inflight cap plus the outbound token budget.
    fn admit_request(&mut self) -> bool {
        if self.inflight_requests.len() >= client_limits::MAX_INFLIGHT_REQUESTS {
            // Expired entries must not hold budget.
            self.inflight_requests.cleanup();

            if self.inflight_requests.len() >= client_limits::MAX_INFLIGHT_REQUESTS {
                return false;
            }
        }

        match self.request_budget.as_mut() {
            Some(budget) => budget.try_acquire(),
            None => true,
        }
    }

    fn is_expected_response(&mut self, message: &Message, from: &SocketAddr) -> bool {
        // Find and remove the matching inflight request
        if let Some(_request) = self.inflight_requests.remove(message.transaction_id, from) {
            return true;
        } else {
            trace!(
                context = "socket_validation",
                message = "Unexpected response id or wrong address"
            );
        }
        false
    }

    /// Increments self.next_tid and returns the previous value.
    fn tid(&mut self) -> u32 {
        // We don't bother much with reusing freed transaction ids,
        // since the timeout is so short we are unlikely to run out
        // of 4294967295 ids in 2 seconds.
        let tid = self.next_tid;
        self.next_tid = self.next_tid.wrapping_add(1);
        tid
    }

    /// Set transactin_id, version and read_only
    fn request_message(&mut self, message: RequestSpecific) -> Message {
        let transaction_id = self.tid();

        Message {
            transaction_id,
            message_type: MessageType::Request(message),
            version: Some(VERSION),
            read_only: !self.server_mode,
            requester_ip: None,
        }
    }

    /// Same as request_message but with request transaction_id and the requester_ip.
    fn response_message(&mut self, message: MessageType, requester_ip: SocketAddr, request_tid: u32) -> Message {
        Message {
            transaction_id: request_tid,
            message_type: message,
            version: Some(VERSION),
            read_only: !self.server_mode,
            // BEP_0042 Only relevant in responses.
            requester_ip: Some(requester_ip),
        }
    }

    /// Send a raw dht message
    fn send(&mut self, address: SocketAddr, mut message: Message) -> Result<(), SendMessageError> {
        let mut bytes = message.to_bytes()?;
        // BEP 32：保留 peer 和令牌，必要时从最远的节点开始裁剪。BEP 44 值另有预算。
        const MAX_DISCOVERY_BYTES: usize = 1024;
        if bytes.len() > MAX_DISCOVERY_BYTES {
            if let MessageType::Response(ResponseSpecific::GetPeers(args)) = &mut message.message_type {
                if let Some(nodes) = args.nodes.take() {
                    let mut nodes = nodes.into_vec();
                    let mut excess = bytes.len() - MAX_DISCOVERY_BYTES;
                    while excess > 0 {
                        let Some(node) = nodes.pop() else { break };
                        excess = excess.saturating_sub(if node.address().is_ipv4() { 26 } else { 38 });
                    }
                    args.nodes = Some(nodes.into_boxed_slice());
                    bytes = message.to_bytes()?;
                }
            }
            if bytes.len() > MAX_DISCOVERY_BYTES
                && matches!(
                    message.message_type,
                    MessageType::Response(
                        ResponseSpecific::FindNode(_) | ResponseSpecific::GetPeers(_) | ResponseSpecific::NoValues(_)
                    )
                )
            {
                return Err(std::io::Error::new(ErrorKind::InvalidData, "oversized discovery response").into());
            }
        }
        let sent = self.socket.send_to(&bytes, address)?;
        if matches!(self.socket, Socket::Controlled(_)) && sent != bytes.len() {
            return Err(std::io::Error::new(ErrorKind::WriteZero, "partial datagram send").into());
        }
        trace!(context = "socket_message_sending", message = ?message);
        Ok(())
    }
}

/// Token bucket that bounds outbound requests on explicit client-only sockets.
#[derive(Debug)]
struct RequestBudget {
    tokens: u32,
    /// When the next token becomes available; the sub-interval remainder stays here.
    next_refill: Instant,
}

impl RequestBudget {
    fn new() -> Self {
        Self {
            tokens: client_limits::REQUEST_BURST,
            next_refill: Instant::now() + client_limits::REQUEST_REFILL_INTERVAL,
        }
    }

    /// Grant due tokens, then spend one if any is left.
    fn try_acquire(&mut self) -> bool {
        let now = Instant::now();

        if now >= self.next_refill {
            let elapsed = now.duration_since(self.next_refill);
            let intervals = elapsed.as_nanos() / client_limits::REQUEST_REFILL_INTERVAL.as_nanos() + 1;
            let intervals = u32::try_from(intervals).unwrap_or(u32::MAX);

            self.tokens = self.tokens.saturating_add(intervals);

            if self.tokens >= client_limits::REQUEST_BURST {
                // A full bucket banks no credit, so restart the schedule from now.
                self.tokens = client_limits::REQUEST_BURST;
                self.next_refill = now + client_limits::REQUEST_REFILL_INTERVAL;
            } else {
                // Only whole intervals are consumed; the remainder stays banked. Reaching
                // here means `intervals` is below the burst, so this cannot overflow.
                self.next_refill += client_limits::REQUEST_REFILL_INTERVAL * intervals;
            }
        }

        if self.tokens == 0 {
            return false;
        }

        self.tokens -= 1;
        true
    }
}

#[derive(thiserror::Error, Debug)]
/// Mainline crate error enum.
pub enum SendMessageError {
    /// Errors related to parsing DHT messages.
    #[error("Failed to parse packet bytes: {0}")]
    BencodeError(#[from] serde_bencode::Error),

    #[error(transparent)]
    /// Transparent [std::io::Error]
    IO(#[from] std::io::Error),
}

#[cfg(test)]
mod test {
    use std::thread;

    use crate::common::{
        AnnouncePeerRequestArguments, GetPeersRequestArguments, Id, PingResponseArguments, PutRequest,
        PutRequestSpecific, RequestTypeSpecific,
    };
    use crate::rpc::client_limits;

    use super::*;

    #[test]
    fn tid() {
        let mut socket = KrpcSocket::server().unwrap();

        assert_eq!(socket.tid(), 0);
        assert_eq!(socket.tid(), 1);
        assert_eq!(socket.tid(), 2);

        socket.next_tid = u32::MAX;

        assert_eq!(socket.tid(), 4294967295);
        assert_eq!(socket.tid(), 0);
    }

    #[test]
    fn recv_request() {
        let mut server = KrpcSocket::server().unwrap();
        let server_address = server.local_addr();

        let mut client = KrpcSocket::client().unwrap();
        client.next_tid = 120;

        let client_address = client.local_addr();
        let request = RequestSpecific {
            requester_id: Id::random(),
            request_type: RequestTypeSpecific::Ping,
        };

        let expected_request = request.clone();

        let server_thread = thread::spawn(move || loop {
            if let Some((message, from)) = server.recv_from() {
                assert_eq!(from.port(), client_address.port());
                assert_eq!(message.transaction_id, 120);
                assert!(message.read_only, "Read-only should be true");
                assert_eq!(message.version, Some(VERSION), "Version should be 'RS'");
                assert_eq!(message.message_type, MessageType::Request(expected_request));
                break;
            }
        });

        client.request(server_address, request);

        server_thread.join().unwrap();
    }

    #[test]
    fn recv_response() {
        let (tx, rx) = flume::bounded(1);

        let mut client = KrpcSocket::client().unwrap();
        let client_address = client.local_addr();

        let responder_id = Id::random();
        let response = ResponseSpecific::Ping(PingResponseArguments { responder_id });

        let server_thread = thread::spawn(move || {
            let mut server = KrpcSocket::client().unwrap();
            let server_address = server.local_addr();
            tx.send(server_address).unwrap();

            loop {
                server.inflight_requests.add(8, client_address);

                if let Some((message, from)) = server.recv_from() {
                    assert_eq!(from.port(), client_address.port());
                    assert_eq!(message.transaction_id, 8);
                    assert!(message.read_only, "Read-only should be true");
                    assert_eq!(message.version, Some(VERSION), "Version should be 'RS'");
                    assert_eq!(
                        message.message_type,
                        MessageType::Response(ResponseSpecific::Ping(PingResponseArguments { responder_id }))
                    );
                    break;
                }
            }
        });

        let server_address = rx.recv().unwrap();

        client.response(server_address, 8, response);

        server_thread.join().unwrap();
    }

    #[test]
    fn client_only_outbound_requests_stay_read_only() {
        // client_only and server_mode conflict: client_only has to win at the socket.
        let mut socket = KrpcSocket::new(&Config {
            server_mode: true,
            client_only: true,
            bind_address: Some(Ipv4Addr::LOCALHOST.into()),
            ..Default::default()
        })
        .unwrap();
        assert!(!socket.server_mode);

        let listener = UdpSocket::bind(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)).unwrap();
        listener.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        let listener_addr = listener.local_addr().unwrap();

        let info_hash = Id::random();
        let peer_port = 45_555;

        socket.request(
            listener_addr,
            RequestSpecific {
                requester_id: Id::random(),
                request_type: RequestTypeSpecific::GetPeers(GetPeersRequestArguments {
                    info_hash,
                    want: Some(crate::common::Want::BOTH),
                }),
            },
        );
        socket.request(
            listener_addr,
            RequestSpecific {
                requester_id: Id::random(),
                request_type: RequestTypeSpecific::Put(PutRequest {
                    token: b"token".as_ref().into(),
                    put_request_type: PutRequestSpecific::AnnouncePeer(AnnouncePeerRequestArguments {
                        info_hash,
                        port: peer_port,
                        implied_port: None,
                    }),
                }),
            },
        );

        let mut received = Vec::new();
        for _ in 0..2 {
            let mut buf = [0u8; MTU];
            let (amt, _) = listener.recv_from(&mut buf).expect("outbound request");
            received.push(Message::from_bytes(&buf[..amt]).unwrap());
        }

        assert!(
            received.iter().all(|message| message.read_only),
            "a client-only node must flag all its requests as read-only"
        );

        let announce = received
            .iter()
            .find_map(|message| match &message.message_type {
                MessageType::Request(RequestSpecific {
                    request_type:
                        RequestTypeSpecific::Put(PutRequest {
                            put_request_type: PutRequestSpecific::AnnouncePeer(arguments),
                            ..
                        }),
                    ..
                }) => Some((*arguments).clone()),
                _ => None,
            })
            .expect("announce_peer request");

        assert_eq!(announce.info_hash, info_hash);
        assert_eq!(announce.port, peer_port);
        assert_ne!(announce.implied_port, Some(true), "peer port should be explicit");
    }

    #[test]
    fn client_only_consumes_expected_response() {
        let mut client = KrpcSocket::new(&Config {
            client_only: true,
            bind_address: Some(Ipv4Addr::LOCALHOST.into()),
            ..Default::default()
        })
        .unwrap();
        let client_address = client.local_addr();

        let responder = UdpSocket::bind(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)).unwrap();
        let responder_addr = responder.local_addr().unwrap();

        client.inflight_requests.add(8, responder_addr);

        let response = Message {
            transaction_id: 8,
            version: Some(VERSION),
            requester_ip: Some(client_address),
            read_only: false,
            message_type: MessageType::Response(ResponseSpecific::Ping(PingResponseArguments {
                responder_id: Id::random(),
            })),
        };

        responder
            .send_to(&response.to_bytes().unwrap(), client_address)
            .unwrap();

        let mut received = None;
        for _ in 0..3 {
            received = client.recv_from();

            if received.is_some() {
                break;
            }
        }

        let (message, from) = received.expect("expected response should be consumed");
        assert_eq!(from, responder_addr);
        assert_eq!(message.transaction_id, 8);
    }

    #[test]
    fn ignore_response_from_wrong_address() {
        let mut server = KrpcSocket::client().unwrap();
        let server_address = server.local_addr();

        let mut client = KrpcSocket::client().unwrap();

        let client_address = client.local_addr();

        server
            .inflight_requests
            .add(8, SocketAddr::new([127, 0, 0, 1].into(), client_address.port() + 1));

        let response = ResponseSpecific::Ping(PingResponseArguments {
            responder_id: Id::random(),
        });

        let _ = response.clone();

        let server_thread = thread::spawn(move || {
            thread::sleep(Duration::from_millis(5));
            assert!(
                server.recv_from().is_none(),
                "Should not receive a response from wrong address"
            );
        });

        client.response(server_address, 8, response);

        server_thread.join().unwrap();
    }

    fn strict_socket() -> KrpcSocket {
        KrpcSocket::new(&Config {
            client_only: true,
            bind_address: Some(Ipv4Addr::LOCALHOST.into()),
            ..Default::default()
        })
        .unwrap()
    }

    fn loopback_listener() -> (UdpSocket, SocketAddr) {
        let listener = UdpSocket::bind(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)).unwrap();
        let address = listener.local_addr().unwrap();

        (listener, address)
    }

    fn ping() -> RequestSpecific {
        RequestSpecific {
            requester_id: Id::random(),
            request_type: RequestTypeSpecific::Ping,
        }
    }

    #[test]
    fn client_bound_socket_request_burst_is_capped() {
        let (_listener, listener_addr) = loopback_listener();
        let mut socket = strict_socket();

        // Freeze refills: the burst assertion must not depend on the wall clock.
        socket.request_budget.as_mut().unwrap().next_refill = Instant::now() + TEST_REFILL_FREEZE;

        let tids = (0..(client_limits::REQUEST_BURST * 4))
            .map(|_| socket.request(listener_addr, ping()))
            .collect::<Vec<_>>();

        assert_eq!(
            socket.inflight_requests.len(),
            client_limits::REQUEST_BURST as usize,
            "only the burst may leave the socket"
        );

        let refused = tids.last().copied().unwrap();
        assert!(
            !socket.inflight(refused),
            "a budget-refused request must not be registered as inflight"
        );
    }

    #[test]
    fn client_bound_socket_token_bucket_keeps_sub_interval_credit() {
        let mut socket = strict_socket();
        let budget = socket.request_budget.as_mut().unwrap();
        let interval = client_limits::REQUEST_REFILL_INTERVAL;

        let start = Instant::now()
            .checked_sub(interval * 3 / 2)
            .expect("monotonic clock must allow backdating the refill schedule");

        budget.tokens = 0;
        budget.next_refill = start;

        assert!(budget.try_acquire());
        assert_eq!(
            budget.tokens, 1,
            "one and a half elapsed intervals grant two tokens, one of which is spent"
        );
        assert_eq!(
            budget.next_refill,
            start + interval * 2,
            "only whole intervals are consumed, so the half interval stays banked"
        );

        // Refusal with a frozen schedule, independent of the wall clock.
        budget.tokens = 0;
        budget.next_refill = Instant::now() + TEST_REFILL_FREEZE;
        assert!(
            !budget.try_acquire(),
            "an empty bucket refuses until the next refill interval"
        );
    }

    #[test]
    fn client_bound_socket_refill_caps_at_burst() {
        let mut socket = strict_socket();
        let budget = socket.request_budget.as_mut().unwrap();
        let now = Instant::now();

        budget.tokens = 0;
        budget.next_refill = now
            .checked_sub(Duration::from_secs(3600))
            .expect("monotonic clock must allow backdating the refill schedule");

        assert!(budget.try_acquire());
        assert_eq!(
            budget.tokens,
            client_limits::REQUEST_BURST - 1,
            "a long idle period must not bank more than the burst"
        );
        assert!(budget.next_refill > now, "a full bucket restarts the refill schedule");
    }

    #[test]
    fn client_bound_socket_inflight_cap_refuses_without_registering() {
        let (_listener, listener_addr) = loopback_listener();
        let mut socket = strict_socket();
        socket.next_tid = 10_000;

        // Fill the inflight table directly; the token budget is not the subject here.
        for tid in 0..client_limits::MAX_INFLIGHT_REQUESTS as u32 {
            socket.inflight_requests.add(tid, listener_addr);
        }

        let tid = socket.request(listener_addr, ping());

        assert!(
            !socket.inflight(tid),
            "a request refused by the inflight cap must not be registered"
        );
        assert_eq!(socket.inflight_requests.len(), client_limits::MAX_INFLIGHT_REQUESTS);
    }

    #[test]
    fn client_bound_positive_control_default_socket_is_unbounded() {
        let (_listener, listener_addr) = loopback_listener();
        let mut socket = KrpcSocket::client().unwrap();

        for _ in 0..(client_limits::MAX_INFLIGHT_REQUESTS + 8) {
            socket.request(listener_addr, ping());
        }

        assert!(socket.inflight_requests.len() > client_limits::MAX_INFLIGHT_REQUESTS);
    }

    #[test]
    fn client_bound_socket_sets_write_timeout_only_when_strict() {
        let strict = strict_socket();
        assert_eq!(
            strict.socket.write_timeout().unwrap(),
            Some(client_limits::WRITE_TIMEOUT)
        );

        let default = KrpcSocket::client().unwrap();
        assert_eq!(default.socket.write_timeout().unwrap(), None);
    }

    #[test]
    fn request_guard_refuses_without_sending_or_spending_and_never_revives_old_generation() {
        use std::sync::{
            atomic::{AtomicBool, AtomicU64, Ordering},
            Arc,
        };

        let (listener, address) = loopback_listener();
        listener.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        let allowed = Arc::new(AtomicBool::new(true));
        let generation = Arc::new(AtomicU64::new(1));
        let current = Arc::clone(&generation);
        let permit = Arc::clone(&allowed);
        let guard = super::super::RequestGuard(Arc::new(move || {
            permit.load(Ordering::Acquire) && current.load(Ordering::Acquire) == 1
        }));
        let mut socket = KrpcSocket::new(&Config {
            client_only: true,
            bind_address: Some(Ipv4Addr::LOCALHOST.into()),
            request_guard: Some(guard),
            ..Default::default()
        })
        .unwrap();
        socket.request_budget.as_mut().unwrap().next_refill = Instant::now() + TEST_REFILL_FREEZE;
        let initial = socket.request_budget.as_ref().unwrap().tokens;
        let tid = socket.try_request(address, ping()).unwrap();
        assert!(socket.inflight(tid));
        let mut buf = [0; MTU];
        assert!(listener.recv_from(&mut buf).is_ok());
        allowed.store(false, Ordering::Release);
        generation.store(2, Ordering::Release);
        assert_eq!(socket.try_request(address, ping()), None);
        allowed.store(true, Ordering::Release);
        assert_eq!(socket.try_request(address, ping()), None);
        let fake = socket.request(address, ping());
        assert!(!socket.inflight(fake));
        assert_eq!(socket.inflight_requests.len(), 1);
        assert_eq!(socket.request_budget.as_ref().unwrap().tokens, initial - 1);
        assert!(listener.recv_from(&mut buf).is_err());
    }

    #[test]
    fn request_filter_refuses_before_sending_and_registers_nothing() {
        fn refuse(_: SocketAddr) -> bool {
            false
        }
        fn permit(_: SocketAddr) -> bool {
            true
        }

        let (listener, listener_addr) = loopback_listener();
        listener.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
        let mut buffer = [0u8; MTU];

        let mut refused = KrpcSocket::new(&Config {
            request_filter: Some(refuse),
            ..Default::default()
        })
        .unwrap();

        assert_eq!(
            refused.try_request(listener_addr, ping()),
            None,
            "a refused target must get no transaction id"
        );
        assert_eq!(
            refused.inflight_requests.len(),
            0,
            "a refused target must not be registered inflight"
        );
        assert!(
            listener.recv_from(&mut buffer).is_err(),
            "a refused target must receive no packet"
        );

        // Positive control: the identical target is reached once the filter permits it.
        let mut permitted = KrpcSocket::new(&Config {
            request_filter: Some(permit),
            ..Default::default()
        })
        .unwrap();

        let tid = permitted.try_request(listener_addr, ping()).expect("permitted target");
        assert!(permitted.inflight(tid));
        assert!(listener.recv_from(&mut buffer).is_ok());

        // No filter keeps the previous behaviour: every target is sent to.
        let mut unfiltered = KrpcSocket::client().unwrap();
        assert!(unfiltered.try_request(listener_addr, ping()).is_some());
        assert!(listener.recv_from(&mut buffer).is_ok());
    }

    #[test]
    fn default_udp_send_error_keeps_inflight() {
        let mut socket = KrpcSocket::client().unwrap();
        let target = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0);
        if let Socket::Default(raw) = &socket.socket {
            assert!(raw.send_to(b"test", target).is_err());
        } else {
            panic!("expected default socket");
        }
        let tid = socket.try_request(target, ping()).expect("legacy default send result");
        assert!(socket.inflight(tid));
        assert_eq!(socket.inflight_requests.len(), 1);
    }

    #[derive(Debug)]
    struct ControlledFake {
        reject_target: bool,
        partial: bool,
        fail: bool,
        oversized: bool,
    }
    impl DatagramIo for ControlledFake {
        fn local_addr(&self) -> std::io::Result<SocketAddr> {
            Ok(SocketAddr::from(([127, 0, 0, 1], 12345)))
        }
        fn check_target(&self, _: SocketAddr) -> std::io::Result<()> {
            if self.reject_target {
                Err(ErrorKind::PermissionDenied.into())
            } else {
                Ok(())
            }
        }
        fn send_to(&mut self, bytes: &[u8], _: SocketAddr) -> std::io::Result<usize> {
            if self.fail {
                Err(ErrorKind::PermissionDenied.into())
            } else if self.partial {
                Ok(bytes.len() - 1)
            } else {
                Ok(bytes.len())
            }
        }
        fn recv_from(&mut self, buffer: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
            if self.oversized {
                Ok((buffer.len() + 1, SocketAddr::from(([127, 0, 0, 1], 12346))))
            } else {
                Err(ErrorKind::WouldBlock.into())
            }
        }
    }

    #[test]
    fn controlled_io_refusal_and_invalid_lengths_leave_no_inflight() {
        let config = Config {
            client_only: true,
            bootstrap: Some(vec![]),
            ..Default::default()
        };
        let address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 12346);
        for (reject_target, partial, fail) in [(true, false, false), (false, true, false), (false, false, true)] {
            let io = ControlledFake {
                reject_target,
                partial,
                fail,
                oversized: true,
            };
            let mut socket = KrpcSocket::new_inner(&config, Some(Box::new(io))).unwrap();
            socket.request_budget.as_mut().unwrap().next_refill = Instant::now() + TEST_REFILL_FREEZE;
            let tokens = socket.request_budget.as_ref().unwrap().tokens;
            assert_eq!(socket.try_request(address, ping()), None);
            assert_eq!(socket.inflight_requests.len(), 0);
            if reject_target {
                assert_eq!(socket.next_tid, 0);
                assert_eq!(socket.request_budget.as_ref().unwrap().tokens, tokens);
            }
            assert!(socket.recv_from().is_none());
        }
    }
}
