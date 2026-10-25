//! Bounded Mesh framing over certificate-verified TLS; lab and native constructors stay explicit.
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
};
use std::{
    collections::VecDeque,
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::Arc,
    time::Duration,
};

pub const MAX_FRAME: usize = 1472;
pub const MAX_QUEUE: usize = 64;
/// Guest DATA leaves eight existing queue slots for signed control progress.
pub(crate) const GUEST_DATA_QUEUE: usize = MAX_QUEUE - 8;
const PARTIAL_MS: u64 = 5000;
const IDLE_MS: u64 = 15000;

pub enum TlsIo {
    Client(StreamOwned<ClientConnection, TcpStream>),
    Server(StreamOwned<ServerConnection, TcpStream>),
}
impl Read for TlsIo {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Client(s) => s.read(out),
            Self::Server(s) => s.read(out),
        }
    }
}
impl Write for TlsIo {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self {
            Self::Client(s) => s.write(bytes),
            Self::Server(s) => s.write(bytes),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Client(s) => s.flush(),
            Self::Server(s) => s.flush(),
        }
    }
}
impl TlsIo {
    fn socket(&self) -> &TcpStream {
        match self {
            Self::Client(s) => &s.sock,
            Self::Server(s) => &s.sock,
        }
    }
}

pub struct Framed<S> {
    io: S,
    input: Vec<u8>,
    output: VecDeque<(Vec<u8>, usize)>,
    clock: u64,
    activity: u64,
    partial: Option<u64>,
    #[cfg(target_os = "linux")]
    native: Option<crate::permit::HostPermit>,
    #[cfg(target_os = "linux")]
    guard: Option<fn(&mut S) -> io::Result<()>>,
    #[cfg(target_os = "linux")]
    shutdown: Option<fn(&mut S)>,
    pub received_frames: u64,
    pub sent_frames: u64,
}
pub type TlsFrames = Framed<TlsIo>;

fn error(kind: io::ErrorKind, message: &'static str) -> io::Error {
    io::Error::new(kind, message)
}

impl<S: Read + Write> Framed<S> {
    fn new(io: S, now: u64) -> Self {
        Self {
            io,
            input: Vec::with_capacity(MAX_FRAME + 2),
            output: VecDeque::new(),
            clock: now,
            activity: now,
            partial: None,
            #[cfg(target_os = "linux")]
            native: None,
            #[cfg(target_os = "linux")]
            guard: None,
            #[cfg(target_os = "linux")]
            shutdown: None,
            received_frames: 0,
            sent_frames: 0,
        }
    }
    fn check_native(&mut self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            if let Some(permit) = &self.native
                && let Err(error) = permit.check()
            {
                if let Some(shutdown) = self.shutdown {
                    shutdown(&mut self.io);
                }
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    error.to_string(),
                ));
            }
            if let Some(guard) = self.guard {
                guard(&mut self.io)?;
            }
        }
        Ok(())
    }
    fn charge_control(&mut self, frame: &[u8]) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if let Some(permit) = &self.native
            && mesh_wire::classify(frame) != mesh_wire::FrameKind::Data
            && let Err(error) = permit.core().charge_control(1)
        {
            if let Some(shutdown) = self.shutdown {
                shutdown(&mut self.io);
            }
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                error.to_string(),
            ));
        }
        #[cfg(not(target_os = "linux"))]
        let _ = frame;
        Ok(())
    }
    pub fn enqueue(&mut self, frame: &[u8]) -> io::Result<()> {
        self.check_native()?;
        if !(28..=MAX_FRAME).contains(&frame.len()) {
            return Err(error(io::ErrorKind::InvalidData, "STREAM_FRAME_LENGTH"));
        }
        if self.output.len() >= MAX_QUEUE {
            return Err(error(io::ErrorKind::WouldBlock, "STREAM_BACKPRESSURE"));
        }
        self.charge_control(frame)?;
        let mut out = Vec::with_capacity(frame.len() + 2);
        out.extend((frame.len() as u16).to_be_bytes());
        out.extend(frame);
        self.output.push_back((out, 0));
        Ok(())
    }
    pub fn queued_frames(&self) -> usize {
        self.output.len()
    }
    pub fn retained_bytes(&self) -> usize {
        self.input.capacity() + self.output.iter().map(|(b, _)| b.capacity()).sum::<usize>()
    }

    pub fn poll(&mut self, now: u64) -> io::Result<Vec<Vec<u8>>> {
        // Check before consuming output or delivering already-decrypted/cached plaintext.
        self.check_native()?;
        let result = self.poll_inner(now);
        #[cfg(target_os = "linux")]
        if result.is_err()
            && let Some(shutdown) = self.shutdown
        {
            shutdown(&mut self.io);
        }
        result
    }
    fn poll_inner(&mut self, now: u64) -> io::Result<Vec<Vec<u8>>> {
        let now = now.max(self.clock);
        self.clock = now;
        if now.saturating_sub(self.activity) >= IDLE_MS
            || self
                .partial
                .is_some_and(|at| now.saturating_sub(at) >= PARTIAL_MS)
        {
            return Err(error(io::ErrorKind::TimedOut, "STREAM_DEADLINE"));
        }
        // A bounded writer never waits for the kernel or a reader that stopped making progress.
        for _ in 0..16 {
            let Some((bytes, offset)) = self.output.front_mut() else {
                break;
            };
            match self.io.write(&bytes[*offset..]) {
                Ok(0) => return Err(error(io::ErrorKind::WriteZero, "STREAM_WRITE_ZERO")),
                Ok(n) => {
                    *offset += n;
                    self.activity = now;
                    if *offset == bytes.len() {
                        self.output.pop_front();
                        self.sent_frames += 1;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        match self.io.flush() {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
        let mut frames = Vec::new();
        for _ in 0..16 {
            while self.input.len() >= 2 {
                let len = u16::from_be_bytes([self.input[0], self.input[1]]) as usize;
                if !(28..=MAX_FRAME).contains(&len) {
                    return Err(error(io::ErrorKind::InvalidData, "STREAM_FRAME_LENGTH"));
                }
                if self.input.len() < len + 2 {
                    break;
                }
                self.check_native()?;
                let frame = self.input[2..2 + len].to_vec();
                self.charge_control(&frame)?;
                frames.push(frame);
                self.input.drain(..2 + len);
                self.received_frames += 1;
                self.partial = if self.input.is_empty() {
                    None
                } else {
                    Some(now)
                };
                if frames.len() >= 32 {
                    return Ok(frames);
                }
            }
            let mut buffer = [0u8; MAX_FRAME + 2];
            let room = MAX_FRAME + 2 - self.input.len();
            match self.io.read(&mut buffer[..room]) {
                Ok(0) => return Err(error(io::ErrorKind::UnexpectedEof, "STREAM_EOF")),
                Ok(n) => {
                    if self.input.is_empty() {
                        self.partial = Some(now);
                    }
                    self.input.extend_from_slice(&buffer[..n]);
                    self.activity = now;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        Ok(frames)
    }
}
impl Framed<TcpStream> {
    /// Explicit Guest-only loopback carrier; ordinary Member framing stays TLS/UDP.
    pub(crate) fn guest(socket: TcpStream, now: u64) -> io::Result<Self> {
        if !socket.local_addr()?.ip().is_loopback() || !socket.peer_addr()?.ip().is_loopback() {
            return Err(error(
                io::ErrorKind::PermissionDenied,
                "M6_GUEST_REAL_NETWORK_PERMIT_REQUIRED",
            ));
        }
        socket.set_nonblocking(true)?;
        socket.set_nodelay(true)?;
        Ok(Self::new(socket, now))
    }
}

impl TlsFrames {
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.socket().local_addr()
    }
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.io.socket().peer_addr()
    }
}

/// A controlled real TCP/TLS pair, using public test-only key material and a pinned test root.
/// Mesh identity is still authenticated by the normal Cookie/Noise/READY exchange inside TLS.
pub fn lab_pair(now: u64) -> io::Result<(TlsFrames, TlsFrames)> {
    lab_pair_named(now, "mesh.lab")
}

fn lab_pair_named(now: u64, name: &'static str) -> io::Result<(TlsFrames, TlsFrames)> {
    let cert = CertificateDer::from(include_bytes!("../fixtures/lab-cert.der").to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        include_bytes!("../fixtures/lab-key.der").to_vec(),
    ));
    let server = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .map_err(|_| error(io::ErrorKind::InvalidData, "LAB_TLS_CONFIG"))?;
    let mut roots = RootCertStore::empty();
    roots
        .add(cert)
        .map_err(|_| error(io::ErrorKind::InvalidData, "LAB_TLS_ROOT"))?;
    let client = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let listener = TcpListener::bind("[::1]:0")?;
    let tcp = TcpStream::connect_timeout(&listener.local_addr()?, Duration::from_secs(2))?;
    let (server_tcp, _) = listener.accept()?;
    for socket in [&tcp, &server_tcp] {
        socket.set_read_timeout(Some(Duration::from_secs(2)))?;
        socket.set_write_timeout(Some(Duration::from_secs(2)))?;
        socket.set_nodelay(true)?;
    }
    let handle = std::thread::spawn(move || -> io::Result<_> {
        let connection = ServerConnection::new(Arc::new(server))
            .map_err(|_| error(io::ErrorKind::InvalidData, "LAB_TLS_SERVER"))?;
        let mut stream = StreamOwned::new(connection, server_tcp);
        stream.conn.set_buffer_limit(Some(4096));
        while stream.conn.is_handshaking() {
            stream.conn.complete_io(&mut stream.sock)?;
        }
        stream.sock.set_nonblocking(true)?;
        Ok(Framed::new(TlsIo::Server(stream), now))
    });
    let connection = ClientConnection::new(
        Arc::new(client),
        ServerName::try_from(name).expect("literal DNS"),
    )
    .map_err(|_| error(io::ErrorKind::InvalidData, "LAB_TLS_CLIENT"))?;
    let mut stream = StreamOwned::new(connection, tcp);
    stream.conn.set_buffer_limit(Some(4096));
    let client_result = (|| {
        while stream.conn.is_handshaking() {
            stream.conn.complete_io(&mut stream.sock)?;
        }
        stream.sock.set_nonblocking(true)?;
        Ok::<_, io::Error>(Framed::new(TlsIo::Client(stream), now))
    })();
    let server_result = handle
        .join()
        .map_err(|_| error(io::ErrorKind::Other, "LAB_TLS_THREAD"))?;
    Ok((client_result?, server_result?))
}

#[cfg(target_os = "linux")]
pub use native_tls::{
    NativeTlsFrames, NativeTlsIo, NativeTlsListener, native_client, native_listener,
};

#[cfg(target_os = "linux")]
mod native_tls {
    use super::*;
    use crate::native::tcp::{GuardedListener, GuardedTcp};
    use crate::permit::HostPermit;
    use mesh_core::NodeId;

    enum Connection {
        Client(StreamOwned<ClientConnection, GuardedTcp>),
        Server(StreamOwned<ServerConnection, GuardedTcp>),
    }
    /// TLS can only access owned, continuously permit-checked TCP streams.
    pub struct NativeTlsIo {
        connection: Connection,
    }
    impl NativeTlsIo {
        fn socket(&mut self) -> &mut GuardedTcp {
            match &mut self.connection {
                Connection::Client(stream) => &mut stream.sock,
                Connection::Server(stream) => &mut stream.sock,
            }
        }
        fn check(&mut self) -> io::Result<()> {
            self.socket().check()
        }
        fn close(&mut self) {
            self.socket().close();
        }
        fn finish<T>(&mut self, result: io::Result<T>) -> io::Result<T> {
            if result.as_ref().is_err_and(|error| {
                !matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                )
            }) {
                self.close();
            }
            result
        }
    }
    impl Read for NativeTlsIo {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            self.check()?;
            let result = match &mut self.connection {
                Connection::Client(stream) => stream.read(bytes),
                Connection::Server(stream) => stream.read(bytes),
            };
            if matches!(result, Ok(0)) && !bytes.is_empty() {
                self.close();
            }
            self.finish(result)
        }
    }
    impl Write for NativeTlsIo {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.check()?;
            let result = match &mut self.connection {
                Connection::Client(stream) => stream.write(bytes),
                Connection::Server(stream) => stream.write(bytes),
            };
            self.finish(result)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.check()?;
            let result = match &mut self.connection {
                Connection::Client(stream) => stream.flush(),
                Connection::Server(stream) => stream.flush(),
            };
            self.finish(result)
        }
    }
    pub type NativeTlsFrames = Framed<NativeTlsIo>;
    impl NativeTlsFrames {
        fn native(io: NativeTlsIo, permit: HostPermit, now: u64) -> Self {
            let mut frames = Self::new(io, now);
            frames.native = Some(permit);
            frames.guard = Some(NativeTlsIo::check);
            frames.shutdown = Some(NativeTlsIo::close);
            frames
        }
        /// The same opaque shared capability used by the raw I/O and plaintext boundaries.
        pub fn permit(&self) -> &HostPermit {
            self.native.as_ref().expect("native TLS permit")
        }
        pub(crate) fn check_live(&mut self) -> io::Result<()> {
            self.check_native()
        }
        pub(crate) fn expected_peer(&mut self) -> Option<NodeId> {
            self.io.socket().expected_peer()
        }
        pub fn local_addr(&mut self) -> io::Result<SocketAddr> {
            self.io.socket().local_addr()
        }
        pub fn peer_addr(&mut self) -> io::Result<SocketAddr> {
            self.io.socket().peer_addr()
        }
    }
    /// Explicit permitted connection; certificate verification uses the caller's normal PKI.
    /// Handshake I/O is deferred to Framed::poll, never performed on an unguarded socket.
    pub fn native_client(
        permit: &HostPermit,
        local: SocketAddr,
        peer: NodeId,
        remote: SocketAddr,
        config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
        now: u64,
    ) -> io::Result<NativeTlsFrames> {
        let mut connection = ClientConnection::new(config, server_name)
            .map_err(|_| error(io::ErrorKind::InvalidInput, "NATIVE_TLS_CLIENT_CONFIG"))?;
        connection.set_buffer_limit(Some(4096));
        let socket = GuardedTcp::connect(permit.clone(), local, peer, remote)?;
        let io = NativeTlsIo {
            connection: Connection::Client(StreamOwned::new(connection, socket)),
        };
        Ok(NativeTlsFrames::native(io, permit.clone(), now))
    }
    /// A precise permit-bound listener, not a Mesh membership or source-identity grant.
    pub struct NativeTlsListener {
        listener: GuardedListener,
        permit: HostPermit,
        config: Arc<ServerConfig>,
    }
    pub fn native_listener(
        permit: &HostPermit,
        local: SocketAddr,
        config: Arc<ServerConfig>,
    ) -> io::Result<NativeTlsListener> {
        let listener = GuardedListener::bind(permit.clone(), local)?;
        Ok(NativeTlsListener {
            listener,
            permit: permit.clone(),
            config,
        })
    }
    impl NativeTlsListener {
        pub fn permit(&self) -> &HostPermit {
            &self.permit
        }
        pub fn local_addr(&mut self) -> io::Result<SocketAddr> {
            self.listener.local_addr()
        }
        pub fn accept(&mut self, now: u64) -> io::Result<NativeTlsFrames> {
            let socket = self.listener.accept()?;
            let mut connection = ServerConnection::new(self.config.clone())
                .map_err(|_| error(io::ErrorKind::InvalidInput, "NATIVE_TLS_SERVER_CONFIG"))?;
            connection.set_buffer_limit(Some(4096));
            let io = NativeTlsIo {
                connection: Connection::Server(StreamOwned::new(connection, socket)),
            };
            Ok(NativeTlsFrames::native(io, self.permit.clone(), now))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Mock {
        input: VecDeque<u8>,
        writes: Vec<u8>,
        step: usize,
        blocked: bool,
        eof: bool,
    }
    impl Read for Mock {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            let n = b.len().min(self.step).min(self.input.len());
            if n == 0 {
                return if self.eof {
                    Ok(0)
                } else {
                    Err(io::ErrorKind::WouldBlock.into())
                };
            }
            for byte in &mut b[..n] {
                *byte = self.input.pop_front().unwrap();
            }
            Ok(n)
        }
    }
    impl Write for Mock {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            if self.blocked {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let n = b.len().min(self.step);
            self.writes.extend(&b[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    fn mock(bytes: Vec<u8>, step: usize) -> Framed<Mock> {
        Framed::new(
            Mock {
                input: bytes.into(),
                writes: Vec::new(),
                step,
                blocked: false,
                eof: false,
            },
            0,
        )
    }
    #[test]
    fn split_prefix_body_and_coalesced_frames_preserve_exact_boundaries() {
        let frame = vec![0x11; 44];
        let mut bytes = Vec::new();
        for _ in 0..2 {
            bytes.extend(44u16.to_be_bytes());
            bytes.extend(&frame);
        }
        for step in [1, 2, 7, 1474] {
            let mut s = mock(bytes.clone(), step);
            let mut out = Vec::new();
            for now in 0..100 {
                out.extend(s.poll(now).unwrap());
                if out.len() == 2 {
                    break;
                }
            }
            assert_eq!(out, [frame.clone(), frame.clone()]);
        }
    }
    #[test]
    fn malformed_lengths_half_open_eof_clock_rollback_and_bounded_backpressure() {
        for len in [0u16, 1, 27, 1473, u16::MAX] {
            assert!(mock(len.to_be_bytes().to_vec(), 1474).poll(0).is_err());
        }
        let mut half = mock(vec![0], 1);
        assert!(half.poll(100).unwrap().is_empty());
        assert!(half.poll(0).is_ok());
        assert!(half.poll(5100).is_err());
        let mut eof = mock(vec![0, 44, 0], 1474);
        eof.io.eof = true;
        assert!(eof.poll(0).is_err());
        let mut blocked = mock(Vec::new(), 1474);
        blocked.io.blocked = true;
        for _ in 0..MAX_QUEUE {
            blocked.enqueue(&[0; 1472]).unwrap();
        }
        assert_eq!(
            blocked.enqueue(&[0; 44]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(blocked.queued_frames(), 64);
        assert!(blocked.retained_bytes() < 100_000);
        assert!(blocked.poll(15000).is_err());
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn closed_native_permit_preserves_queue_and_cached_plaintext_without_io() {
        let mut nodes = crate::experiment::setup_hop(1, &[], false).unwrap();
        // Synthetic authorization/OS facts only; no native physical bind or TLS handshake.
        crate::permit::tests::with_synthetic_native(&mut nodes[0], &[], |node| {
            let permit = node.native.as_ref().unwrap().clone();
            let mut frames = mock(Vec::new(), 1474);
            frames.output.push_back((vec![0; 30], 0));
            frames.input.extend_from_slice(&28u16.to_be_bytes());
            frames.input.extend_from_slice(&[0; 28]);
            frames.native = Some(permit.clone());
            permit.close();
            assert_eq!(
                frames.poll(0).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            assert_eq!(
                frames.enqueue(&[0; 28]).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            assert_eq!(frames.queued_frames(), 1);
            assert_eq!(frames.output.front().unwrap().1, 0);
            assert_eq!(frames.input.len(), 30);
            assert!(frames.io.writes.is_empty());
            assert_eq!(frames.received_frames, 0);
            assert_eq!(frames.sent_frames, 0);
        });
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn live_socket_guard_precedes_cached_plaintext_and_enqueue_with_valid_permit() {
        fn reject(_: &mut Mock) -> io::Result<()> {
            Err(error(
                io::ErrorKind::PermissionDenied,
                "TEST_DEVICE_CHANGED",
            ))
        }
        let mut nodes = crate::experiment::setup_hop(1, &[], false).unwrap();
        // Synthetic permit and mock guard only; no device or physical socket is created.
        crate::permit::tests::with_synthetic_native(&mut nodes[0], &[], |node| {
            let permit = node.native.as_ref().unwrap().clone();
            let mut frames = mock(Vec::new(), 1474);
            frames.native = Some(permit.clone());
            frames.guard = Some(reject);
            frames.input.extend_from_slice(&28u16.to_be_bytes());
            frames.input.extend_from_slice(&[0; 28]);
            assert_eq!(
                frames.poll(0).unwrap_err().to_string(),
                "TEST_DEVICE_CHANGED"
            );
            assert_eq!(
                frames.enqueue(&[0; 28]).unwrap_err().to_string(),
                "TEST_DEVICE_CHANGED"
            );
            assert_eq!(frames.input.len(), 30);
            assert_eq!(frames.received_frames, 0);
            assert_eq!(frames.queued_frames(), 0);
            assert!(frames.io.writes.is_empty());
            assert!(permit.check().is_ok());
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_control_rate_refusal_does_not_revoke_shared_permit() {
        let mut nodes = crate::experiment::setup_hop(1, &[], false).unwrap();
        // Synthetic metadata only; the framing mock performs no native socket I/O.
        crate::permit::tests::with_synthetic_native(&mut nodes[0], &[], |node| {
            let permit = node.native.as_ref().unwrap().clone();
            let mut frames = mock(Vec::new(), 1474);
            frames.native = Some(permit.clone());
            for _ in 0..64 {
                if permit.core().charge_control(1).is_err() {
                    break;
                }
            }
            assert_eq!(
                frames.enqueue(&[0; 28]).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            assert_eq!(frames.queued_frames(), 0);
            assert!(permit.check().is_ok());
        });
    }
    #[test]
    fn real_verified_tls_carries_mesh_boundaries() {
        let (mut a, mut b) = lab_pair(0).unwrap();
        a.enqueue(&[0x12; 44]).unwrap();
        let mut found = Vec::new();
        for now in 0..100 {
            a.poll(now).unwrap();
            found.extend(b.poll(now).unwrap());
            if !found.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(found, [vec![0x12; 44]]);
    }
    #[test]
    fn tls_rejects_wrong_server_identity_instead_of_disabling_verification() {
        assert!(lab_pair_named(0, "wrong.mesh.lab").is_err());
    }
}

#[cfg(test)]
mod guest_queue_tests {
    use super::*;
    #[test]
    fn guest_data_ceiling_preserves_control_slots() {
        let mut frames = Framed::new(std::io::Cursor::new(Vec::new()), 0);
        for _ in 0..GUEST_DATA_QUEUE {
            frames.enqueue(&[0; 28]).unwrap();
        }
        assert_eq!(frames.queued_frames(), 56);
        for _ in GUEST_DATA_QUEUE..MAX_QUEUE {
            frames.enqueue(&[0; 28]).unwrap();
        }
        assert_eq!(frames.queued_frames(), MAX_QUEUE);
        assert!(frames.enqueue(&[0; 28]).is_err());
    }
}
