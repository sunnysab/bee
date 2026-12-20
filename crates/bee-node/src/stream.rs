//! Bounded Mesh framing over TCP; lab and permit-guarded native constructors stay explicit.
use std::{
    collections::VecDeque,
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    time::Duration,
};

/// DATA and Guest reliable frames share the DATA carrier budget.
pub const MAX_FRAME: usize = bee_wire::DATA_FRAME_MAX;
/// A verified Member CONTROL may use the whole TCP stream frame budget.
pub const MAX_CONTROL_FRAME: usize = bee_wire::envelope::STREAM_MAX;
const MIN_FRAME: usize = bee_wire::MIN_LEN;
pub const MAX_QUEUE: usize = 64;
/// Whole queued wire bytes, including every two-byte prefix.
pub const MAX_QUEUE_BYTES: usize = 120 * 1024;
/// Guest DATA leaves eight existing queue slots for signed control progress.
///
/// Guest 数据面由 Linux 的 `service/guest` 承担；Android 上还没有 Guest 接入通道。
#[cfg(any(test, target_os = "linux"))]
pub(crate) const GUEST_DATA_QUEUE: usize = MAX_QUEUE - 8;
const PARTIAL_MS: u64 = 5000;
/// Permit one missed probe interval plus scheduling/network grace before closing an idle stream.
pub(crate) const IDLE_MS: u64 = 2 * crate::PROBE_INTERVAL_MS + 5_000;

/// The carrier-specific liveness seam of one framed byte stream.
///
/// Framing itself owns only length bounds, queue bounds and partial/idle progress. A carrier may
/// revalidate its OS/authorization facts here, but it must not move byte or CONTROL accounting
/// into framing; verified Node CONTROL is charged by the carrier at the verified call site.
pub trait StreamIo: Read + Write {
    fn check(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn close(&mut self) {}

    fn close_member(&mut self) {
        self.close();
    }
}

struct Outbound {
    bytes: Vec<u8>,
    offset: usize,
    path: Option<bee_core::PathId>,
    publication: Option<u64>,
    member: Option<(
        std::sync::Arc<crate::node::member_firewall::QueuedPacket>,
        bool,
    )>,
}

pub struct Framed<S> {
    io: S,
    input: Vec<u8>,
    input_start: usize,
    output: VecDeque<Outbound>,
    output_bytes: usize,
    clock: u64,
    activity: u64,
    partial: Option<u64>,
    terminal: Option<io::Error>,
    closed: bool,
    /// Guest reliable carriers keep both DATA and CONTROL inside the DATA frame budget.
    guest: bool,
    pub received_frames: u64,
    pub sent_frames: u64,
}
pub type TcpFrames = Framed<crate::runtime::Io<TcpStream>>;
impl StreamIo for crate::runtime::Io<TcpStream> {
    fn close_member(&mut self) {
        let _ = self.shutdown(std::net::Shutdown::Both);
    }
}

fn error(kind: io::ErrorKind, message: &'static str) -> io::Error {
    io::Error::new(kind, message)
}

/// The longest frame this exact payload may occupy on this carrier.
/// Member CONTROL uses the stream budget; DATA, Guest DATA and Guest CONTROL keep the DATA budget.
fn frame_budget(guest: bool, frame: &[u8]) -> usize {
    if !guest && bee_wire::classify(frame) == bee_wire::FrameKind::Control {
        MAX_CONTROL_FRAME
    } else {
        MAX_FRAME
    }
}

fn fits(guest: bool, frame: &[u8]) -> bool {
    (MIN_FRAME..=frame_budget(guest, frame)).contains(&frame.len())
}

fn viable_prefix(len: usize) -> bool {
    // A full frame, not just its prefix, decides whether the larger MEMBER CONTROL budget applies.
    (MIN_FRAME..=MAX_CONTROL_FRAME).contains(&len)
}

fn oversized_without_control_header(guest: bool, len: usize, buffered: &[u8]) -> bool {
    if len <= MAX_FRAME {
        return false;
    }
    guest
        || (buffered.len() >= 6
            && bee_wire::classify(&buffered[2..6]) != bee_wire::FrameKind::Control)
}

impl<S: StreamIo> Framed<S> {
    fn new(io: S, now: u64) -> Self {
        Self::with_guest(io, now, false)
    }
    fn with_guest(io: S, now: u64, guest: bool) -> Self {
        Self {
            io,
            input: Vec::with_capacity(MAX_FRAME + 2),
            input_start: 0,
            output: VecDeque::new(),
            output_bytes: 0,
            clock: now,
            activity: now,
            partial: None,
            terminal: None,
            closed: false,
            guest,
            received_frames: 0,
            sent_frames: 0,
        }
    }
    /// Converts a Member lab/native constructor result to the Guest reliable carrier budget.
    /// Native listener/connect callers choose this explicitly; default constructors stay Member.
    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn into_guest(mut self) -> Self {
        self.guest = true;
        self
    }
    fn check_carrier(&mut self) -> io::Result<()> {
        self.io.check()
    }
    pub fn enqueue(&mut self, frame: &[u8]) -> io::Result<()> {
        self.enqueue_tagged(frame, None, None)
    }
    /// Local accounting tag only; it is never serialized in the TCP frame.
    pub(crate) fn enqueue_path(&mut self, path: bee_core::PathId, frame: &[u8]) -> io::Result<()> {
        self.enqueue_tagged(frame, Some(path), None)
    }
    /// Local own-Node provenance only; no tag is serialized or granted to ordinary frames.
    pub(crate) fn enqueue_local_publication(
        &mut self,
        sequence: u64,
        frame: &[u8],
    ) -> io::Result<()> {
        self.enqueue_tagged(frame, None, Some(sequence))
    }
    #[cfg(any(test, target_os = "linux", windows))]
    pub(crate) fn discard_local_publications(&mut self, current: Option<u64>) {
        self.output.retain(|frame| {
            let keep =
                frame.offset > 0 || frame.publication.is_none() || frame.publication == current;
            if !keep {
                self.output_bytes -= frame.bytes.len();
            }
            keep
        });
    }
    fn enqueue_tagged(
        &mut self,
        frame: &[u8],
        path: Option<bee_core::PathId>,
        publication: Option<u64>,
    ) -> io::Result<()> {
        self.check_carrier()?;
        if !fits(self.guest, frame) {
            return Err(error(io::ErrorKind::InvalidData, "STREAM_FRAME_LENGTH"));
        }
        if self.output.len() >= MAX_QUEUE
            || self.output_bytes.saturating_add(frame.len() + 2) > MAX_QUEUE_BYTES
        {
            return Err(error(io::ErrorKind::WouldBlock, "STREAM_BACKPRESSURE"));
        }
        let mut out = Vec::with_capacity(frame.len() + 2);
        out.extend((frame.len() as u16).to_be_bytes());
        out.extend(frame);
        self.output_bytes += out.len();
        self.output.push_back(Outbound {
            bytes: out,
            offset: 0,
            path,
            publication,
            member: None,
        });
        Ok(())
    }
    /// 将刚入队的同路径帧作为一个成员数据包整体追踪。
    pub(crate) fn mark_member_frames(
        &mut self,
        count: usize,
        packet: crate::node::member_firewall::QueuedPacket,
    ) -> io::Result<()> {
        if count == 0 || count > self.output.len() {
            return Err(error(
                io::ErrorKind::InvalidInput,
                "STREAM_MEMBER_FRAME_COUNT",
            ));
        }
        let start = self.output.len() - count;
        let path = self.output[start].path;
        if path.is_none()
            || self
                .output
                .iter()
                .skip(start)
                .any(|frame| frame.path != path || frame.offset != 0 || frame.member.is_some())
        {
            return Err(error(io::ErrorKind::Other, "STREAM_MEMBER_FRAME_STATE"));
        }
        let packet = std::sync::Arc::new(packet);
        for (index, frame) in self.output.iter_mut().skip(start).enumerate() {
            frame.member = Some((packet.clone(), index + 1 == count));
        }
        Ok(())
    }
    /// 撤销尚未标记、尚未写出的队列尾部同路径分片。
    pub(crate) fn discard_member_tail(&mut self, count: usize) -> io::Result<()> {
        if count > self.output.len() {
            return Err(error(
                io::ErrorKind::InvalidInput,
                "STREAM_MEMBER_FRAME_COUNT",
            ));
        }
        if count == 0 {
            return Ok(());
        }
        let start = self.output.len() - count;
        let path = self.output[start].path;
        if path.is_none()
            || self
                .output
                .iter()
                .skip(start)
                .any(|frame| frame.path != path || frame.offset != 0 || frame.member.is_some())
        {
            return Err(error(io::ErrorKind::Other, "STREAM_MEMBER_FRAME_STATE"));
        }
        self.output_bytes -= self
            .output
            .iter()
            .skip(start)
            .map(|frame| frame.bytes.len())
            .sum::<usize>();
        self.output.truncate(start);
        Ok(())
    }
    pub(crate) fn has_queued_data(&self) -> bool {
        self.output
            .iter()
            .any(|frame| bee_wire::classify(&frame.bytes[2..]) == bee_wire::FrameKind::Data)
    }
    pub fn queued_frames(&self) -> usize {
        self.output.len()
    }
    pub(crate) fn queued_path(&self, path: bee_core::PathId) -> (usize, usize) {
        self.output
            .iter()
            .filter(|frame| frame.path == Some(path))
            .fold((0, 0), |(frames, bytes), frame| {
                (frames + 1, bytes + frame.bytes.len() - frame.offset)
            })
    }
    pub(crate) fn retain_path_ids(&self, paths: &mut std::collections::BTreeSet<bee_core::PathId>) {
        paths.extend(self.output.iter().filter_map(|frame| frame.path));
    }
    pub fn retained_bytes(&self) -> usize {
        self.input.capacity()
            + self
                .output
                .iter()
                .map(|frame| {
                    // 分片按序出队，只有末帧计入共享的 IP 原文，避免重复计数。
                    let original = match &frame.member {
                        Some((packet, true)) => packet.retained_bytes(),
                        _ => 0,
                    };
                    frame.bytes.capacity() + original
                })
                .sum::<usize>()
    }

    fn buffered(&self) -> bool {
        if self.terminal.is_some() {
            return true;
        }
        let input = &self.input[self.input_start..];
        input.get(..2).is_some_and(|prefix| {
            let len = u16::from_be_bytes([prefix[0], prefix[1]]) as usize;
            !viable_prefix(len)
                || oversized_without_control_header(self.guest, len, input)
                || input.len() >= len + 2
        })
    }

    pub fn poll(&mut self, now: u64) -> io::Result<Vec<Vec<u8>>> {
        self.poll_tracked(now, |_, _, _| {})
    }
    pub(crate) fn poll_tracked(
        &mut self,
        now: u64,
        written: impl FnMut(bee_core::PathId, usize, bool),
    ) -> io::Result<Vec<Vec<u8>>> {
        self.poll_tracked_publication(now, None, written)
    }
    pub(crate) fn poll_tracked_publication(
        &mut self,
        now: u64,
        current: Option<u64>,
        written: impl FnMut(bee_core::PathId, usize, bool),
    ) -> io::Result<Vec<Vec<u8>>> {
        self.poll_member_frames(now, current, written, |_, _| {
            Err(error(
                io::ErrorKind::PermissionDenied,
                "STREAM_MEMBER_CALLBACK_REQUIRED",
            ))
        })
    }
    pub(crate) fn poll_member_frames(
        &mut self,
        now: u64,
        current: Option<u64>,
        mut written: impl FnMut(bee_core::PathId, usize, bool),
        mut member: impl FnMut(&crate::node::member_firewall::QueuedPacket, bool) -> io::Result<()>,
    ) -> io::Result<Vec<Vec<u8>>> {
        self.poll_with(now, current, &mut written, &mut member)
    }
    fn poll_with(
        &mut self,
        now: u64,
        current: Option<u64>,
        written: &mut impl FnMut(bee_core::PathId, usize, bool),
        member: &mut impl FnMut(&crate::node::member_firewall::QueuedPacket, bool) -> io::Result<()>,
    ) -> io::Result<Vec<Vec<u8>>> {
        if self.closed {
            return Err(error(io::ErrorKind::NotConnected, "STREAM_CLOSED"));
        }
        // Check before consuming output or delivering cached frames.
        self.check_carrier()?;
        let mut member_failed = false;
        let result = self.poll_inner(now, current, written, &mut |packet, complete| {
            let result = member(packet, complete);
            member_failed |= result.is_err();
            result
        });
        if member_failed {
            self.closed = true;
            self.io.close_member();
        } else if result.is_err() {
            self.io.close();
        }
        result
    }
    fn poll_inner(
        &mut self,
        now: u64,
        current: Option<u64>,
        written: &mut impl FnMut(bee_core::PathId, usize, bool),
        member: &mut impl FnMut(&crate::node::member_firewall::QueuedPacket, bool) -> io::Result<()>,
    ) -> io::Result<Vec<Vec<u8>>> {
        if let Some(error) = self.terminal.take() {
            return Err(error);
        }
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
            let Some(frame) = self.output.front_mut() else {
                break;
            };
            // First-byte commit: a partial length prefix already belongs to the stream.
            if frame.offset == 0 && frame.publication.is_some() && frame.publication != current {
                self.output_bytes -= frame.bytes.len();
                self.output.pop_front();
                continue;
            }
            if let Some((packet, _)) = &frame.member {
                member(packet, false)?;
            }
            match self.io.write(&frame.bytes[frame.offset..]) {
                Ok(0) => return Err(error(io::ErrorKind::WriteZero, "STREAM_WRITE_ZERO")),
                Ok(n) => {
                    frame.offset += n;
                    self.activity = now;
                    if let Some(path) = frame.path {
                        written(path, n, frame.offset == frame.bytes.len());
                    }
                    if frame.offset == frame.bytes.len() {
                        if let Some((packet, true)) = &frame.member {
                            member(packet, true)?;
                        }
                        self.output_bytes -= frame.bytes.len();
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
            while self.input.len() - self.input_start >= 2 {
                let input = &self.input[self.input_start..];
                let len = u16::from_be_bytes([input[0], input[1]]) as usize;
                if !viable_prefix(len) || oversized_without_control_header(self.guest, len, input) {
                    return Err(error(io::ErrorKind::InvalidData, "STREAM_FRAME_LENGTH"));
                }
                if len > MAX_FRAME && input.len() < 6 {
                    break;
                }
                if input.len() < len + 2 {
                    break;
                }
                self.check_carrier()?;
                let frame = self.input[self.input_start + 2..self.input_start + 2 + len].to_vec();
                if !fits(self.guest, &frame) {
                    return Err(error(io::ErrorKind::InvalidData, "STREAM_FRAME_LENGTH"));
                }
                frames.push(frame);
                self.input_start += 2 + len;
                self.received_frames += 1;
                self.partial = if self.input_start == self.input.len() {
                    None
                } else {
                    Some(now)
                };
                if frames.len() >= 32 {
                    return Ok(frames);
                }
            }
            // Compact only before the next read, not once per decoded frame.
            if self.input_start != 0 {
                self.input.copy_within(self.input_start.., 0);
                self.input.truncate(self.input.len() - self.input_start);
                self.input_start = 0;
            }
            let len = self.input.len();
            let room = (MAX_CONTROL_FRAME + 2 - len).min(MAX_FRAME + 2);
            // Read directly into initialized spare space, keeping growth bounded to the frame limit.
            self.input.reserve_exact(room);
            self.input.resize(len + room, 0);
            let read = self.io.read(&mut self.input[len..]);
            self.input
                .truncate(len + read.as_ref().copied().unwrap_or(0));
            match read {
                Ok(0) => {
                    let error = error(io::ErrorKind::UnexpectedEof, "STREAM_EOF");
                    if frames.is_empty() {
                        return Err(error);
                    }
                    self.terminal = Some(error);
                    return Ok(frames);
                }
                Ok(_) => {
                    if len == 0 {
                        self.partial = Some(now);
                    }
                    self.activity = now;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    if frames.is_empty() {
                        return Err(e);
                    }
                    self.terminal = Some(e);
                    return Ok(frames);
                }
            }
        }
        Ok(frames)
    }
}
impl Framed<crate::runtime::Io<TcpStream>> {
    /// Wraps one already accepted OS stream as a Member carrier.
    ///
    /// The tuple is admitted by the Node's transport policy before this is called; framing itself
    /// only bounds lengths, queues and progress.
    pub(crate) fn from_stream(socket: TcpStream, now: u64) -> Self {
        Framed::new(socket.into(), now)
    }
    /// Explicit Guest-only constructor; both endpoints must remain on loopback.
    #[cfg(target_os = "linux")]
    pub(crate) fn guest(socket: TcpStream, now: u64) -> io::Result<Self> {
        if !socket.local_addr()?.ip().is_loopback() || !socket.peer_addr()?.ip().is_loopback() {
            return Err(error(
                io::ErrorKind::PermissionDenied,
                "SERVICE_GUEST_REAL_NETWORK_PERMIT_REQUIRED",
            ));
        }
        socket.set_nonblocking(true)?;
        socket.set_nodelay(true)?;
        Ok(Self::with_guest(socket.into(), now, true))
    }
}

impl TcpFrames {
    pub(crate) fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if self.buffered() {
            return std::task::Poll::Ready(Ok(()));
        }
        let mut readiness = crate::runtime::Readiness::default();
        readiness.add(self.io.poll_read_ready(cx));
        if !self.output.is_empty() {
            readiness.add(self.io.poll_write_ready(cx));
        }
        readiness.finish()
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.io.peer_addr()
    }
}

/// A direct Member listener over an ordinary OS socket.
///
/// The address only has to be a unicast tuple: the Node's transport policy admits each accepted
/// connection before it becomes a Mesh carrier.
pub struct DirectTcpListener {
    listener: crate::runtime::Io<TcpListener>,
}
impl DirectTcpListener {
    pub fn bind(local: SocketAddr) -> io::Result<Self> {
        if !bee_core::transport::is_unicast_target(local) {
            return Err(error(
                io::ErrorKind::InvalidInput,
                "SERVICE_TCP_BAD_ENDPOINT",
            ));
        }
        let listener = TcpListener::bind(local)?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener: listener.into(),
        })
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        self.listener.poll_read_ready(cx)
    }
    pub fn local_addr(&mut self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
    pub fn accept(&mut self, now: u64) -> io::Result<TcpFrames> {
        let (socket, _) = self
            .listener
            .try_io(tokio::io::Interest::READABLE, TcpListener::accept)?;
        socket.set_nonblocking(true)?;
        socket.set_nodelay(true)?;
        Ok(Framed::from_stream(socket, now))
    }
}

/// Connects one direct Member carrier from the exact configured `local` tuple to `remote`.
///
/// The Node checks transport policy before calling this factory. The five-second timeout and
/// cancellation of the future both close the socket; `now` is the caller's monotonic clock.
pub async fn connect_direct(
    local: SocketAddr,
    remote: SocketAddr,
    now: u64,
) -> io::Result<TcpFrames> {
    use bee_core::transport::is_unicast_target;
    if !is_unicast_target(local)
        || !is_unicast_target(remote)
        || local.is_ipv6() != remote.is_ipv6()
    {
        return Err(error(
            io::ErrorKind::InvalidInput,
            "SERVICE_TCP_BAD_ENDPOINT",
        ));
    }
    let socket = if local.is_ipv6() {
        tokio::net::TcpSocket::new_v6()?
    } else {
        tokio::net::TcpSocket::new_v4()?
    };
    // Match Native's bind behavior: retry an exact source after closing, without REUSEPORT.
    socket.set_reuseaddr(true)?;
    socket.bind(local)?;
    let socket = tokio::time::timeout(Duration::from_secs(5), socket.connect(remote))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
    socket.set_nodelay(true)?;
    Ok(Framed::from_stream(socket.into_std()?, now))
}

/// A controlled real loopback TCP pair; authentication remains in the Mesh protocol.
#[cfg(any(test, feature = "test-support"))]
pub fn lab_pair(now: u64) -> io::Result<(TcpFrames, TcpFrames)> {
    let listener = TcpListener::bind("[::1]:0")?;
    let tcp = TcpStream::connect_timeout(&listener.local_addr()?, Duration::from_secs(2))?;
    let (server_tcp, _) = listener.accept()?;
    for socket in [&tcp, &server_tcp] {
        socket.set_nonblocking(true)?;
        socket.set_nodelay(true)?;
    }
    Ok((
        Framed::new(tcp.into(), now),
        Framed::new(server_tcp.into(), now),
    ))
}

#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
pub use windows::{NativeTcpFrames, NativeTcpIo, NativeTcpListener};
#[cfg(target_os = "windows")]
pub(crate) use windows::{is_interface_unavailable, native_client, native_listener};

#[cfg(target_os = "linux")]
pub(crate) use native_tcp::native_client_until;
#[cfg(target_os = "linux")]
pub use native_tcp::{
    NativeTcpFrames, NativeTcpIo, NativeTcpListener, native_client, native_listener,
};

#[cfg(target_os = "linux")]
mod native_tcp {
    use super::*;
    use crate::native::tcp::{GuardedListener, GuardedTcp};
    use crate::permit::HostPermit;
    use bee_core::NodeId;

    /// Owns a continuously permit-checked TCP stream without exposing its socket.
    pub struct NativeTcpIo {
        socket: GuardedTcp,
        permit: HostPermit,
    }
    impl NativeTcpIo {
        fn permit(&self) -> &HostPermit {
            &self.permit
        }
    }
    impl StreamIo for NativeTcpIo {
        fn check(&mut self) -> io::Result<()> {
            self.socket.check()
        }
        fn close(&mut self) {
            self.socket.close();
        }
    }
    impl Read for NativeTcpIo {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            self.socket.read(bytes)
        }
    }
    impl Write for NativeTcpIo {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.socket.write(bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.socket.flush()
        }
    }
    pub type NativeTcpFrames = Framed<NativeTcpIo>;
    impl NativeTcpFrames {
        pub(crate) fn poll_ready(
            &mut self,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            if self.buffered() {
                return std::task::Poll::Ready(Ok(()));
            }
            let mut readiness = crate::runtime::Readiness::default();
            readiness.add(self.io.socket.poll_read_ready(cx));
            if !self.output.is_empty() {
                readiness.add(self.io.socket.poll_write_ready(cx));
            }
            readiness.finish()
        }

        fn native(io: NativeTcpIo, now: u64) -> Self {
            Self::new(io, now)
        }
        /// The same opaque shared capability used by raw I/O and cached frame boundaries.
        pub fn permit(&self) -> &HostPermit {
            self.io.permit()
        }
        pub(crate) fn check_live(&mut self) -> io::Result<()> {
            self.check_carrier()
        }
        pub(crate) fn expected_peer(&mut self) -> Option<NodeId> {
            self.io.socket.expected_peer()
        }
        pub fn local_addr(&mut self) -> io::Result<SocketAddr> {
            self.io.socket.local_addr()
        }
        pub fn peer_addr(&mut self) -> io::Result<SocketAddr> {
            self.io.socket.peer_addr()
        }
    }
    /// Explicit permitted connection; Mesh authentication remains in the existing protocol.
    pub fn native_client(
        permit: &HostPermit,
        local: SocketAddr,
        peer: NodeId,
        remote: SocketAddr,
        now: u64,
    ) -> io::Result<NativeTcpFrames> {
        native_client_until(permit, local, peer, remote, now, || false)
    }

    pub(crate) fn native_client_until(
        permit: &HostPermit,
        local: SocketAddr,
        peer: NodeId,
        remote: SocketAddr,
        now: u64,
        cancelled: impl Fn() -> bool,
    ) -> io::Result<NativeTcpFrames> {
        let socket = GuardedTcp::connect(permit.clone(), local, peer, remote, cancelled)?;
        Ok(NativeTcpFrames::native(
            NativeTcpIo {
                socket,
                permit: permit.clone(),
            },
            now,
        ))
    }
    /// A precise permit-bound listener, not a Mesh membership or source-identity grant.
    pub struct NativeTcpListener {
        listener: GuardedListener,
        permit: HostPermit,
    }
    pub fn native_listener(
        permit: &HostPermit,
        local: SocketAddr,
    ) -> io::Result<NativeTcpListener> {
        let listener = GuardedListener::bind(permit.clone(), local)?;
        Ok(NativeTcpListener {
            listener,
            permit: permit.clone(),
        })
    }
    impl NativeTcpListener {
        pub(crate) fn poll_ready(
            &mut self,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            self.listener.poll_read_ready(cx)
        }

        pub fn permit(&self) -> &HostPermit {
            &self.permit
        }
        pub fn local_addr(&mut self) -> io::Result<SocketAddr> {
            self.listener.local_addr()
        }
        pub fn accept(&mut self, now: u64) -> io::Result<NativeTcpFrames> {
            let socket = self.listener.accept()?;
            Ok(NativeTcpFrames::native(
                NativeTcpIo {
                    socket,
                    permit: self.permit.clone(),
                },
                now,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn direct_listener_clears_readiness_after_draining_connections() {
        crate::runtime::handle().block_on(async {
            let socket = TcpListener::bind("127.0.0.1:0").unwrap();
            socket.set_nonblocking(true).unwrap();
            let mut listener = DirectTcpListener {
                listener: socket.into(),
            };
            let address = listener.local_addr().unwrap();
            for _ in 0..2 {
                let _client = TcpStream::connect(address).unwrap();
                tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    std::future::poll_fn(|cx| listener.poll_ready(cx)),
                )
                .await
                .unwrap()
                .unwrap();
                let _accepted = listener.accept(0).unwrap();
                assert!(
                    matches!(listener.accept(0), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
                );
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(listener.poll_ready(&mut cx).is_pending());
            }
        });
    }

    struct Mock {
        input: VecDeque<u8>,
        writes: Vec<u8>,
        step: usize,
        blocked: bool,
        eof: bool,
        closed: bool,
        #[cfg(target_os = "linux")]
        native: Option<crate::permit::HostPermit>,
        #[cfg(target_os = "linux")]
        reject_check: Option<&'static str>,
        write_error_after: Option<usize>,
        write_limit: Option<usize>,
        flush_error: bool,
        read_error: bool,
    }
    impl StreamIo for Mock {
        fn check(&mut self) -> io::Result<()> {
            if self.closed {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "MOCK_STREAM_CLOSED",
                ));
            }
            #[cfg(target_os = "linux")]
            {
                if let Some(permit) = &self.native
                    && let Err(error) = permit.check()
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        error.to_string(),
                    ));
                }
                if let Some(message) = self.reject_check {
                    return Err(error(io::ErrorKind::PermissionDenied, message));
                }
            }
            Ok(())
        }
        fn close(&mut self) {
            self.closed = true;
        }
    }
    impl Read for Mock {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            if self.read_error {
                return Err(io::ErrorKind::ConnectionReset.into());
            }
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
            if self
                .write_error_after
                .is_some_and(|limit| self.writes.len() >= limit)
            {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            if self.blocked
                || self
                    .write_limit
                    .is_some_and(|limit| self.writes.len() >= limit)
            {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let n = b.len().min(self.step).min(
                self.write_limit
                    .map_or(usize::MAX, |limit| limit - self.writes.len()),
            );
            self.writes.extend(&b[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            if self.flush_error {
                Err(io::ErrorKind::BrokenPipe.into())
            } else {
                Ok(())
            }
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
                closed: false,
                #[cfg(target_os = "linux")]
                native: None,
                #[cfg(target_os = "linux")]
                reject_check: None,
                write_error_after: None,
                write_limit: None,
                flush_error: false,
                read_error: false,
            },
            0,
        )
    }
    #[test]
    fn local_publication_fence_rechecks_blocked_frames_without_dropping_other_work() {
        let mut stream = mock(Vec::new(), MAX_FRAME + 2);
        stream.io.blocked = true;
        stream.enqueue_local_publication(1, &[0x11; 28]).unwrap();
        stream.enqueue_local_publication(2, &[0x22; 28]).unwrap();
        stream.enqueue(&[0x33; 28]).unwrap();
        let path = [7; 16];
        stream.enqueue_path(path, &[0x44; 28]).unwrap();
        stream
            .poll_tracked_publication(0, Some(1), |_, _, _| unreachable!())
            .unwrap();
        assert_eq!(stream.queued_frames(), 4);
        assert_eq!(stream.output_bytes, 120);
        stream.discard_local_publications(Some(2));
        assert_eq!(stream.output_bytes, 90);
        assert_eq!(
            stream.queued_frames(),
            3,
            "only the revoked unstarted version goes"
        );
        stream.io.blocked = false;
        let mut accounted = 0;
        stream
            .poll_tracked_publication(1, None, |id, bytes, complete| {
                assert_eq!(id, path);
                assert!(complete);
                accounted += bytes;
            })
            .unwrap();
        assert_eq!(accounted, 30);
        assert_eq!(stream.sent_frames, 2);
        assert_eq!(stream.output_bytes, 0);
        let mut receiver = mock(stream.io.writes.clone(), MAX_FRAME + 2);
        assert_eq!(
            receiver.poll(1).unwrap(),
            vec![vec![0x33; 28], vec![0x44; 28]]
        );
    }

    #[test]
    fn publication_withdrawal_finishes_even_a_partial_prefix_but_not_the_next_stale_frame() {
        for committed in [1, 2, 3, 16] {
            let mut stream = mock(Vec::new(), MAX_FRAME + 2);
            stream.io.write_limit = Some(committed);
            stream.enqueue_local_publication(1, &[0x11; 28]).unwrap();
            stream.enqueue_local_publication(1, &[0x22; 28]).unwrap();
            stream.enqueue(&[0x33; 28]).unwrap();
            stream
                .poll_tracked_publication(0, Some(1), |_, _, _| unreachable!())
                .unwrap();
            assert_eq!(stream.io.writes.len(), committed);
            assert_eq!(stream.output_bytes, 90);
            stream.discard_local_publications(None);
            assert_eq!(stream.queued_frames(), 2);
            assert_eq!(stream.output_bytes, 60);
            stream.io.write_limit = None;
            stream
                .poll_tracked_publication(1, None, |_, _, _| unreachable!())
                .unwrap();
            assert_eq!(stream.queued_frames(), 0);
            assert_eq!(stream.output_bytes, 0);
            let mut receiver = mock(stream.io.writes.clone(), MAX_FRAME + 2);
            assert_eq!(
                receiver.poll(1).unwrap(),
                vec![vec![0x11; 28], vec![0x33; 28]]
            );
        }
    }

    #[test]
    fn complete_frames_are_delivered_before_eof_and_truncated_tail_is_reported_next() {
        let frame = vec![0x42; 28];
        let mut wire = (frame.len() as u16).to_be_bytes().to_vec();
        wire.extend(&frame);
        for tail in [Vec::new(), vec![0, 28, 1, 2]] {
            let mut bytes = wire.clone();
            bytes.extend(tail);
            let mut framed = mock(bytes, MAX_FRAME);
            framed.io.eof = true;
            assert_eq!(framed.poll(0).unwrap(), vec![frame.clone()]);
            assert!(framed.buffered());
            assert_eq!(
                framed.poll(1).unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
        }
    }

    #[test]
    fn real_tcp_delivers_the_last_frame_when_the_sender_closes() {
        let (mut sender, mut receiver) = lab_pair(0).unwrap();
        let frame = vec![0x42; 28];
        sender.enqueue(&frame).unwrap();
        sender.poll(0).unwrap();
        assert_eq!(sender.sent_frames, 1);
        drop(sender);
        assert_eq!(receiver.poll(1).unwrap(), vec![frame]);
        assert_eq!(
            receiver.poll(2).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn queued_data_detection_keeps_partial_frames_visible_without_changing_bytes() {
        let mut stream = mock(Vec::new(), 1);
        stream.enqueue(&[0x7f; 44]).unwrap();
        assert!(!stream.has_queued_data());
        let mut frame = vec![0; 44];
        frame[0] = bee_wire::DATA_PREFIX;
        stream.enqueue_path([7; 16], &frame).unwrap();
        assert!(stream.has_queued_data());
        stream.poll(0).unwrap();
        assert!(stream.has_queued_data());
    }

    #[test]
    fn path_accounting_tracks_actual_partial_writes_without_changing_wire_bytes() {
        let path = [0x77; 16];
        let frame = vec![0x11; 44];
        let mut stream = mock(Vec::new(), 1);
        stream.enqueue_path(path, &frame).unwrap();
        stream.enqueue(&[0x22; 28]).unwrap();
        assert_eq!(stream.queued_path(path), (1, 46));
        let mut bytes = 0;
        let mut complete = 0;
        for now in 0..4 {
            stream
                .poll_tracked(now, |id, written, done| {
                    assert_eq!(id, path);
                    bytes += written;
                    complete += usize::from(done);
                })
                .unwrap();
            if now == 0 {
                assert_eq!(bytes, 16);
                assert_eq!(complete, 0);
                assert_eq!(stream.queued_path(path), (1, 30));
            }
        }
        assert_eq!((bytes, complete), (46, 1));
        assert_eq!(stream.queued_path(path), (0, 0));
        assert_eq!(&stream.io.writes[..2], &44u16.to_be_bytes());
        assert_eq!(&stream.io.writes[2..46], frame.as_slice());
        // 四轮只写出 64 字节；第二帧虽然只剩 12 字节，仍占用完整的 30 字节。
        assert_eq!(stream.output_bytes, 30);
        stream.poll(4).unwrap();
        assert_eq!(&stream.io.writes[46..48], &28u16.to_be_bytes());
        assert_eq!(&stream.io.writes[48..], &[0x22; 28]);
        assert_eq!(stream.output_bytes, 0);
        stream.enqueue_path(path, &frame).unwrap();
        stream.enqueue_path(path, &frame).unwrap();
        stream.discard_member_tail(1).unwrap();
        assert_eq!(stream.output_bytes, 46);
        stream.discard_member_tail(1).unwrap();
        assert_eq!(stream.output_bytes, 0);
    }

    #[test]
    fn partial_write_accounting_survives_write_flush_and_read_errors() {
        for failure in 0..3 {
            let path = [0x78; 16];
            let mut stream = mock(Vec::new(), 7);
            stream.enqueue_path(path, &[0x11; MAX_FRAME]).unwrap();
            match failure {
                0 => stream.io.write_error_after = Some(7),
                1 => stream.io.flush_error = true,
                _ => stream.io.read_error = true,
            }
            let mut bytes = 0;
            let mut complete = 0;
            assert!(
                stream
                    .poll_tracked(0, |id, written, done| {
                        assert_eq!(id, path);
                        bytes += written;
                        complete += usize::from(done);
                    })
                    .is_err()
            );
            assert_eq!(bytes, stream.io.writes.len());
            assert!(bytes > 0 && bytes < MAX_FRAME + 2);
            assert_eq!(complete, 0);
            assert_eq!(stream.queued_path(path), (1, MAX_FRAME + 2 - bytes));
            assert_eq!(stream.output_bytes, MAX_FRAME + 2);
            let before = bytes;
            stream.io.blocked = true;
            assert!(
                stream
                    .poll_tracked(1, |_, written, done| {
                        bytes += written;
                        complete += usize::from(done);
                    })
                    .is_err()
            );
            assert_eq!((bytes, complete), (before, 0));
        }
    }

    #[test]
    fn incoming_activity_can_keep_a_blocked_path_queue_past_the_gc_age() {
        let path = [0x79; 16];
        let mut stream = mock(Vec::new(), MAX_FRAME + 2);
        stream.enqueue_path(path, &[0x11; 44]).unwrap();
        stream.io.blocked = true;
        for step in 0..=110 {
            stream.io.input.extend(28u16.to_be_bytes());
            stream.io.input.extend([0x22; 28]);
            assert_eq!(
                stream
                    .poll_tracked(step * 14_000, |_, _, _| panic!("blocked write"))
                    .unwrap()
                    .len(),
                1
            );
        }
        let mut retained = std::collections::BTreeSet::new();
        stream.retain_path_ids(&mut retained);
        assert_eq!(retained, std::collections::BTreeSet::from([path]));
        assert_eq!(stream.queued_path(path), (1, 46));
        stream.io.blocked = false;
        stream.poll_tracked(1_540_001, |_, _, _| {}).unwrap();
        retained.clear();
        stream.retain_path_ids(&mut retained);
        assert!(retained.is_empty());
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
        let short_frame = vec![0x22; 28];
        let mut wire = Vec::new();
        for _ in 0..40 {
            wire.extend(28u16.to_be_bytes());
            wire.extend(&short_frame);
        }
        let mut stream = mock(wire, MAX_FRAME + 2);
        assert_eq!(stream.poll(0).unwrap(), vec![short_frame.clone(); 32]);
        assert!(stream.buffered());
        assert_eq!(stream.poll(1).unwrap(), vec![short_frame; 8]);
        assert!(!stream.buffered());
    }
    #[test]
    fn malformed_lengths_half_open_eof_clock_rollback_and_bounded_backpressure() {
        for len in [0u16, 1, 27] {
            assert!(mock(len.to_be_bytes().to_vec(), 1474).poll(0).is_err());
        }
        // A prefix may still become Member CONTROL, so the body decides the DATA ceiling.
        let mut oversized = 1473u16.to_be_bytes().to_vec();
        oversized.extend(vec![0; 1473]);
        assert!(mock(oversized, 1474).poll(0).is_err());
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
        assert!(blocked.poll(crate::PROBE_INTERVAL_MS + 5_000).is_ok());
        assert!(blocked.poll(IDLE_MS).is_err());
    }
    #[test]
    fn member_control_uses_the_stream_budget_while_data_and_guest_stay_bounded() {
        let mut control = vec![0u8; MAX_CONTROL_FRAME];
        control[..4].copy_from_slice(b"CTRL");
        let mut wire = (control.len() as u16).to_be_bytes().to_vec();
        wire.extend(&control);
        let mut framed = mock(wire, MAX_FRAME + 2);
        let mut received = Vec::new();
        for now in 0..100 {
            received.extend(framed.poll(now).unwrap());
            if !received.is_empty() {
                break;
            }
        }
        assert_eq!(received, [control]);
        // The same length without the CONTROL prefix is outside the DATA/Guest carrier budget.
        let mut data = vec![0u8; MAX_CONTROL_FRAME];
        data[0] = bee_wire::DATA_PREFIX;
        let mut wire = (data.len() as u16).to_be_bytes().to_vec();
        wire.extend(&data);
        let mut framed = mock(wire, MAX_FRAME + 2);
        let mut failed = false;
        for now in 0..100 {
            if framed.poll(now).is_err() {
                failed = true;
                break;
            }
        }
        assert!(failed);
        // Only the prefix and four header bytes are needed to refuse a non-CONTROL oversize.
        let mut wire = (MAX_FRAME as u16 + 1).to_be_bytes().to_vec();
        wire.extend(b"DATA");
        assert_eq!(
            mock(wire, 1).poll(0).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
    #[test]
    fn guest_carrier_keeps_control_and_data_inside_the_1472_budget() {
        let mut frames = mock(Vec::new(), MAX_FRAME + 2).into_guest();
        let mut control = vec![0u8; MAX_FRAME];
        control[..4].copy_from_slice(b"CTRL");
        frames.enqueue(&control).unwrap();
        assert_eq!(frames.queued_frames(), 1);
        let mut oversized = vector_with_prefix(MAX_FRAME + 1, b"CTRL");
        assert_eq!(
            frames.enqueue(&oversized[2..]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        oversized[2] = bee_wire::DATA_PREFIX;
        assert_eq!(
            frames.enqueue(&oversized[2..]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        // Incoming Guest lengths above the DATA budget fail as soon as the prefix arrives.
        let mut framed = mock(vector_with_prefix(MAX_FRAME + 1, b"CTRL"), 1).into_guest();
        assert_eq!(
            framed.poll(0).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
    fn vector_with_prefix(len: usize, header: &[u8; 4]) -> Vec<u8> {
        let mut wire = (len as u16).to_be_bytes().to_vec();
        let mut frame = vec![0u8; len];
        frame[..4].copy_from_slice(header);
        wire.extend(frame);
        wire
    }
    #[test]
    fn queued_wire_bytes_are_capped_independently_of_the_frame_count() {
        let mut frames = mock(Vec::new(), MAX_FRAME + 2);
        let mut control = vec![0u8; 5000];
        control[..4].copy_from_slice(b"CTRL");
        let mut queued = 0;
        while queued + control.len() + 2 <= MAX_QUEUE_BYTES {
            frames.enqueue(&control).unwrap();
            queued += control.len() + 2;
        }
        assert!(frames.queued_frames() < MAX_QUEUE);
        assert_eq!(
            frames.enqueue(&control).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(frames.output_bytes, queued);
        assert!(frames.retained_bytes() >= queued);
        assert!(frames.retained_bytes() <= MAX_QUEUE_BYTES + frames.input.capacity());
        frames.io.write_limit = Some(1);
        frames.poll(0).unwrap();
        assert_eq!(frames.output_bytes, queued);
        assert_eq!(
            frames.enqueue(&control).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        frames.io.write_limit = None;
        frames.poll(1).unwrap();
        assert!(frames.output_bytes < queued);
        frames.enqueue(&control).unwrap();
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn closed_native_permit_preserves_queue_and_cached_frames_without_io() {
        let mut nodes = crate::experiment::setup_hop(1, &[], false).unwrap();
        // Synthetic authorization/OS facts only; no native physical bind or connection.
        crate::permit::tests::with_synthetic_native(&mut nodes[0], &[], |node| {
            let permit = node.native_io.native.as_ref().unwrap().clone();
            let mut frames = mock(Vec::new(), 1474);
            frames.output_bytes = 30;
            frames.output.push_back(Outbound {
                bytes: vec![0; 30],
                offset: 0,
                path: None,
                publication: None,
                member: None,
            });
            frames.input.extend_from_slice(&28u16.to_be_bytes());
            frames.input.extend_from_slice(&[0; 28]);
            frames.io.native = Some(permit.clone());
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
            assert_eq!(frames.output.front().unwrap().offset, 0);
            assert_eq!(frames.input.len(), 30);
            assert!(frames.io.writes.is_empty());
            assert_eq!(frames.received_frames, 0);
            assert_eq!(frames.sent_frames, 0);
        });
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn live_socket_guard_precedes_cached_frames_and_enqueue_with_valid_permit() {
        let mut nodes = crate::experiment::setup_hop(1, &[], false).unwrap();
        // Synthetic permit and mock guard only; no device or physical socket is created.
        crate::permit::tests::with_synthetic_native(&mut nodes[0], &[], |node| {
            let permit = node.native_io.native.as_ref().unwrap().clone();
            let mut frames = mock(Vec::new(), 1474);
            frames.io.native = Some(permit.clone());
            frames.io.reject_check = Some("TEST_DEVICE_CHANGED");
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
    fn framing_does_not_charge_native_control_units() {
        let mut nodes = crate::experiment::setup_hop(1, &[], false).unwrap();
        // Synthetic metadata only; the framing mock performs no native socket I/O.
        crate::permit::tests::with_synthetic_native(&mut nodes[0], &[], |node| {
            let permit = node.native_io.native.as_ref().unwrap().clone();
            let mut frames = mock(Vec::new(), 1474);
            frames.io.native = Some(permit.clone());
            for _ in 0..64 {
                if permit.core().charge_control(1).is_err() {
                    break;
                }
            }
            assert!(permit.core().charge_control(1).is_err());
            // Even a non-DATA frame now passes framing; verified Node CONTROL pays separately.
            frames.enqueue(&[0; 28]).unwrap();
            assert_eq!(frames.queued_frames(), 1);
            assert!(permit.check().is_ok());
        });
    }
    #[test]
    fn real_tcp_carries_mesh_boundaries() {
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
    fn tcp_wire_is_length_prefix_followed_by_unmodified_synthetic_frame() {
        let (mut sender, mut receiver) = lab_pair(0).unwrap();
        let frame = [0x12; 44];
        sender.enqueue(&frame).unwrap();
        for now in 0..100 {
            sender.poll(now).unwrap();
            if sender.queued_frames() == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(sender.queued_frames(), 0);
        receiver.io.set_nonblocking(false).unwrap();
        receiver
            .io
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut wire = [0; 46];
        receiver.io.read_exact(&mut wire).unwrap();
        assert_eq!(&wire[..2], &44u16.to_be_bytes());
        assert_eq!(&wire[2..], &frame);
    }
}

#[cfg(test)]
mod guest_queue_tests {
    use super::*;
    impl StreamIo for std::io::Cursor<Vec<u8>> {}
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
