//! 宿主 TUN 助手的本地通道。支持继承的匿名 socketpair 和 systemd 接受的有名连接。
//!
//! `AF_UNIX`/`SOCK_SEQPACKET` 每个记录承载一帧：四字节大端长度加 JSON，整帧至多 64 KiB。
//! 每帧最多传一个文件描述符，接收的描述符均为 close-on-exec。
//!
//! What a frame *means* (operation names, versions, resource limits, address policy) belongs to
//! `super`, which owns the message layer; nothing of that is duplicated here. This layer only
//! refuses what it cannot account for: truncated frames, truncated or malformed control data,
//! several descriptors in one record, empty records, a closed or foreign peer, and malformed JSON.
//! A refused record never leaves a received descriptor open.
//!
//! Linux-only (`SOCK_SEQPACKET`, `SO_PEERCRED`, `MSG_CMSG_CLOEXEC`); registered by `super`.
use bee_core::{Error, Result};
use serde_json::Value;
use std::{
    io::Write,
    mem::size_of,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::ffi::OsStrExt,
    },
    path::Path,
    time::Instant,
};

fn invalid(code: &'static str) -> Error {
    Error::Invalid(code)
}

/// One whole frame: the length header plus the JSON body.
const FRAME_MAX: usize = 64 * 1024;
const HEADER: usize = size_of::<u32>();
const PAYLOAD_MAX: usize = FRAME_MAX - HEADER;
/// Control space for four descriptors. More than one is always refused; the spare room keeps
/// "several descriptors arrived" distinguishable from "the control area was truncated". The kernel
/// reports `SCM_RIGHTS` as one header per descriptor, so each slot costs a whole aligned space.
const FDS_MAX: usize = 4;
/// Bytes one descriptor costs in a control area: its header, its payload and the padding after it.
const SLOT_BYTES: usize = cmsg_align(size_of::<libc::cmsghdr>() + size_of::<libc::c_int>());
/// Four descriptor slots plus one slot of slack: when more descriptors arrive than fit, the kernel
/// may write one partial trailing header, and it must land inside the buffer given to `recvmsg`.
const CONTROL_BYTES: usize = (FDS_MAX + 1) * SLOT_BYTES;

/// Control messages are padded to `CMSG_ALIGN`, i.e. to `sizeof(size_t)`.
const fn cmsg_align(length: usize) -> usize {
    let align = size_of::<usize>();
    length.div_ceil(align) * align
}

/// A control buffer aligned for `cmsghdr`, which is what `sendmsg` and `recvmsg` require of
/// `msg_control`.
#[repr(align(8))]
struct Control([u8; CONTROL_BYTES]);

/// One end of the private channel.
///
/// The descriptor is owned here alone, never duplicated, and stays close-on-exec for its whole
/// life. The parent may clear that flag only inside `pre_exec`, where it hands the one child end
/// across `exec`; `from_inherited` restores it in the child.
#[derive(Debug)]
pub(super) struct Channel {
    socket: OwnedFd,
}

impl Channel {
    /// Creates the one socketpair the host split uses. Both ends are close-on-exec and
    /// non-blocking, and neither is bound, so no other process can connect to either end.
    pub(super) fn pair() -> Result<(Self, Self)> {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `fds` is a two-element array the kernel fills on success, no pointer outlives the
        // call, and the socket type is a constant rather than user input.
        let created = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
                fds.as_mut_ptr(),
            )
        };
        if created < 0 {
            return Err(invalid("HOST_IPC_CREATE"));
        }
        // SAFETY: the successful call above created exactly these two descriptors, nothing else
        // owns them yet, so each one is transferred exactly once. If a later check fails, both are
        // dropped and closed here.
        let first = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        // SAFETY: same call, same reasoning, for the second descriptor of the pair.
        let second = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        Ok((Self::checked(first)?, Self::checked(second)?))
    }

    /// Takes over the one descriptor a parent passed through `exec`.
    ///
    /// The end must be a connected `AF_UNIX`/`SOCK_SEQPACKET` socket with an unnamed peer and a
    /// root peer that is this process's parent. Together these refuse every other descriptor the
    /// child could have been given: a file, a stream socket, a bound or listening socket, a socket
    /// from another process, and a socket from a non-root process.
    ///
    /// # Safety
    ///
    /// `fd` must be an open descriptor that the caller exclusively owns and transfers here. The
    /// caller must not use or close it afterwards, whatever this call returns: the channel takes
    /// that single ownership and closes the descriptor on every error path.
    pub(super) unsafe fn from_inherited(fd: RawFd) -> Result<Self> {
        if fd < 0 {
            return Err(invalid("HOST_IPC_DESCRIPTOR"));
        }
        // SAFETY: the caller guarantees a unique open descriptor, so this is its only owner; on any
        // later error it is dropped and closed exactly once.
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        Self::check_shape(&socket)?;
        Self::check_name(&socket)?;
        Self::check_credentials(&socket)?;
        Self::checked(socket)
    }

    /// Connects to the named listener and verifies the identity captured by the kernel at listen.
    pub(super) fn connect(path: &Path, uid: u32, gid: u32) -> Result<Self> {
        let (address, length) = named_address(path)?;
        // SAFETY: no pointer arguments; a successful call returns a new owned descriptor.
        let fd = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: transfer the newly created descriptor; the sockaddr lives through connect.
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        if unsafe { libc::connect(fd, std::ptr::from_ref(&address).cast(), length) } < 0 {
            // AF_UNIX returns EAGAIN for a full accept queue; do not wait or fall back.
            return Err(std::io::Error::last_os_error().into());
        }
        check_named(&socket, path, true)?;
        require_peer(&socket, uid, gid)?;
        Ok(Self { socket })
    }

    /// Accepts only a connected end for this listener and the configured service account.
    pub(super) fn from_accepted(socket: OwnedFd, path: &Path, uid: u32, gid: u32) -> Result<Self> {
        Self::check_shape(&socket)?;
        check_named(&socket, path, false)?;
        Self::check_name(&socket)?;
        require_peer(&socket, uid, gid)?;
        Self::checked(socket)
    }

    /// Checks an idle channel before reusing a cached route confirmation, without consuming frames.
    pub(super) fn check_alive(&self) -> Result<()> {
        let mut descriptor = libc::pollfd {
            fd: self.as_raw_fd(),
            events: libc::POLLRDHUP,
            revents: 0,
        };
        // SAFETY: one live pollfd; zero timeout never waits for the peer.
        if unsafe { libc::poll(&mut descriptor, 1, 0) } < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if descriptor.revents & (libc::POLLRDHUP | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)
            != 0
        {
            return Err(invalid("HOST_IPC_CLOSED"));
        }
        Ok(())
    }

    /// Sends one value and, when given, exactly one descriptor as a single frame.
    ///
    /// `fd` stays owned by the caller; `SCM_RIGHTS` duplicates it into the receiving process. A
    /// frame is sent whole or reported as an error, and the same absolute `deadline` bounds every
    /// wait, so a slow peer cannot extend the caller's budget.
    pub(super) fn send(&self, value: &Value, fd: Option<RawFd>, deadline: Instant) -> Result<()> {
        if Instant::now() >= deadline {
            return Err(invalid("HOST_IPC_TIMEOUT"));
        }
        let body = encode(value)?;
        let length = u32::try_from(body.len()).map_err(|_| invalid("HOST_IPC_FRAME_TOO_LARGE"))?;
        let mut header = length.to_be_bytes();
        let mut iovec = [
            libc::iovec {
                iov_base: header.as_mut_ptr().cast(),
                iov_len: header.len(),
            },
            libc::iovec {
                // The kernel only reads this buffer for `sendmsg`; nothing writes through it.
                iov_base: body.as_ptr().cast_mut().cast(),
                iov_len: body.len(),
            },
        ];
        let mut control = Control([0u8; CONTROL_BYTES]);
        // SAFETY: `msghdr` is plain old data and all zero is a valid empty message.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = iovec.as_mut_ptr();
        message.msg_iovlen = iovec.len() as _;
        if let Some(fd) = fd {
            message.msg_control = control.0.as_mut_ptr().cast();
            message.msg_controllen = write_descriptor(&mut control, fd)? as _;
        }
        let total = HEADER + body.len();
        loop {
            if Instant::now() >= deadline {
                return Err(invalid("HOST_IPC_TIMEOUT"));
            }
            // SAFETY: `message` describes live buffers that outlive the call and `sendmsg` only
            // reads them. `MSG_NOSIGNAL` keeps a vanished peer from raising `SIGPIPE`, and
            // `MSG_DONTWAIT` turns "queue full" into the `EAGAIN` handled below.
            let sent = unsafe {
                libc::sendmsg(
                    self.socket.as_raw_fd(),
                    &message,
                    libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
                )
            };
            if sent >= 0 {
                if sent as usize != total {
                    return Err(invalid("HOST_IPC_SHORT_WRITE"));
                }
                return Ok(());
            }
            let error = std::io::Error::last_os_error();
            match error.raw_os_error() {
                // A signal or a full queue is a wait, not a new budget: every retry re-reads the
                // same absolute deadline.
                Some(libc::EINTR) => continue,
                Some(libc::EAGAIN) => {
                    wait(self.socket.as_raw_fd(), libc::POLLOUT, deadline)?;
                    continue;
                }
                Some(libc::EPIPE | libc::ECONNRESET | libc::ENOTCONN) => {
                    return Err(invalid("HOST_IPC_CLOSED"));
                }
                Some(libc::EBADF) => return Err(invalid("HOST_IPC_DESCRIPTOR")),
                Some(libc::EMSGSIZE) => return Err(invalid("HOST_IPC_FRAME_TOO_LARGE")),
                _ => return Err(error.into()),
            }
        }
    }

    /// Receives exactly one frame: a JSON value and at most one descriptor.
    ///
    /// Arrival order is preserved by `SOCK_SEQPACKET`, so one record is never split or merged. A
    /// zero-length read is reported as a close when the peer has hung up and as an empty record
    /// otherwise; neither is ever accepted as a frame. The read buffer is one fixed 64KiB allocation
    /// per call, so no peer can make this side grow beyond a single frame.
    pub(super) fn recv(&self, deadline: Instant) -> Result<(Value, Option<OwnedFd>)> {
        let mut frame = vec![0u8; FRAME_MAX];
        let mut control = Control([0u8; CONTROL_BYTES]);
        let (length, flags, control_length) = loop {
            let mut iovec = [libc::iovec {
                iov_base: frame.as_mut_ptr().cast(),
                iov_len: frame.len(),
            }];
            // SAFETY: `msghdr` is plain old data. The iovec and the control buffer are re-described
            // on every attempt because `recvmsg` rewrites both lengths.
            let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
            message.msg_iov = iovec.as_mut_ptr();
            message.msg_iovlen = iovec.len() as _;
            message.msg_control = control.0.as_mut_ptr().cast();
            // The fixed control buffer fits in socklen_t on both libc implementations.
            message.msg_controllen = CONTROL_BYTES as _;
            wait(self.socket.as_raw_fd(), libc::POLLIN, deadline)?;
            // SAFETY: the message describes live writable buffers, and `MSG_CMSG_CLOEXEC` makes
            // every descriptor the kernel installs close-on-exec before it is visible here. The
            // socket itself is non-blocking, so a readiness race surfaces as `EAGAIN` above instead
            // of blocking past the deadline.
            let received = unsafe {
                libc::recvmsg(
                    self.socket.as_raw_fd(),
                    &mut message,
                    libc::MSG_CMSG_CLOEXEC,
                )
            };
            if received >= 0 {
                break (received as usize, message.msg_flags, message.msg_controllen);
            }
            let error = std::io::Error::last_os_error();
            match error.raw_os_error() {
                // Both mean "nothing was consumed": wait again under the same deadline.
                Some(libc::EINTR | libc::EAGAIN) => continue,
                Some(libc::ECONNRESET | libc::ENOTCONN) => return Err(invalid("HOST_IPC_CLOSED")),
                _ => return Err(error.into()),
            }
        };
        // Descriptors are taken first so that every refusal below drops them: an error must not
        // leak the descriptor a hostile or broken peer attached to a refused frame.
        let (mut descriptors, malformed) = parse_control(&control, control_length as _);
        // Truncation is reported before any structural complaint: a truncated control area can end
        // in a partial header, which is a consequence of the truncation rather than a second fault.
        if flags & libc::MSG_CTRUNC != 0 {
            return Err(invalid("HOST_IPC_CONTROL_TRUNCATED"));
        }
        if malformed {
            return Err(invalid("HOST_IPC_CONTROL"));
        }
        if flags & libc::MSG_TRUNC != 0 {
            return Err(invalid("HOST_IPC_TRUNCATED"));
        }
        if descriptors.len() > 1 {
            return Err(invalid("HOST_IPC_MULTIPLE_FDS"));
        }
        // An empty seqpacket can still carry SCM_RIGHTS; adopt/drop those before refusing it.
        if length == 0 {
            return Err(invalid(if hung_up(self.socket.as_raw_fd()) {
                "HOST_IPC_CLOSED"
            } else {
                "HOST_IPC_EMPTY_FRAME"
            }));
        }
        let frame = &frame[..length];
        if frame.len() < HEADER {
            return Err(invalid("HOST_IPC_MALFORMED_FRAME"));
        }
        let mut declared = [0u8; HEADER];
        declared.copy_from_slice(&frame[..HEADER]);
        let declared = usize::try_from(u32::from_be_bytes(declared))
            .map_err(|_| invalid("HOST_IPC_FRAME_TOO_LARGE"))?;
        if declared == 0 {
            return Err(invalid("HOST_IPC_EMPTY_FRAME"));
        }
        if declared > PAYLOAD_MAX {
            return Err(invalid("HOST_IPC_FRAME_TOO_LARGE"));
        }
        // The record must carry exactly the announced body. Trailing bytes are not an extension
        // point: a sender that disagrees with its own header is malformed.
        if frame.len() != HEADER + declared {
            return Err(invalid("HOST_IPC_MALFORMED_FRAME"));
        }
        let value =
            serde_json::from_slice(&frame[HEADER..]).map_err(|_| invalid("HOST_IPC_JSON"))?;
        if Instant::now() >= deadline {
            return Err(invalid("HOST_IPC_TIMEOUT"));
        }
        Ok((value, descriptors.pop()))
    }

    /// Enforces the descriptor invariants this module relies on: close-on-exec and non-blocking.
    ///
    /// Without `O_NONBLOCK` a readiness race could still block past the caller's deadline, so the
    /// flag is set rather than assumed, even for an inherited descriptor.
    fn checked(socket: OwnedFd) -> Result<Self> {
        // SAFETY: `socket` stays owned and live for the call; `F_GETFD` takes no pointer argument.
        let flags = unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_GETFD) };
        if flags < 0 {
            return Err(invalid("HOST_IPC_DESCRIPTOR"));
        }
        if flags & libc::FD_CLOEXEC == 0 {
            // SAFETY: the same live, owned descriptor; `F_SETFD` only changes descriptor flags.
            let applied =
                unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC) };
            if applied < 0 {
                return Err(invalid("HOST_IPC_DESCRIPTOR"));
            }
        }
        // SAFETY: the same live descriptor, now queried for its status flags.
        let status = unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_GETFL) };
        if status < 0 {
            return Err(invalid("HOST_IPC_DESCRIPTOR"));
        }
        if status & libc::O_NONBLOCK == 0 {
            // SAFETY: `F_SETFL` only changes status flags of this owned descriptor.
            let applied = unsafe {
                libc::fcntl(socket.as_raw_fd(), libc::F_SETFL, status | libc::O_NONBLOCK)
            };
            if applied < 0 {
                return Err(invalid("HOST_IPC_DESCRIPTOR"));
            }
        }
        Ok(Self { socket })
    }

    /// Refuses anything that is not already the private channel's socket type.
    fn check_shape(socket: &OwnedFd) -> Result<()> {
        let domain = socket_option(socket, libc::SO_DOMAIN)?;
        let kind = socket_option(socket, libc::SO_TYPE)?;
        if domain == libc::AF_UNIX && kind == libc::SOCK_SEQPACKET {
            Ok(())
        } else {
            Err(invalid("HOST_IPC_SOCKET_SHAPE"))
        }
    }

    /// Requires an unnamed peer address, which is the shape a socketpair end reports.
    fn check_name(socket: &OwnedFd) -> Result<()> {
        let (address, length) = socket_address(socket, true)?;
        // A socketpair end has no address: the kernel reports only the family, plus at most one
        // zero name byte depending on the release. A bound path or abstract name is longer, and
        // that is what would make the end reachable from outside this pair.
        let family = size_of::<libc::sa_family_t>();
        let length = length as usize;
        let unnamed = length <= family || (length == family + 1 && address.sun_path[0] == 0);
        if address.sun_family != libc::AF_UNIX as libc::sa_family_t || !unnamed {
            return Err(invalid("HOST_IPC_PEER_NAME"));
        }
        Ok(())
    }

    /// Requires a root peer that is this process's parent, i.e. the manager that created the pair.
    ///
    /// The group is not consulted: uid 0 plus the parent pid already names the only acceptable
    /// peer, and the unprivileged side can still change its own group.
    fn check_credentials(socket: &OwnedFd) -> Result<()> {
        let credentials = peer_credentials(socket)?;
        // SAFETY: getppid has no arguments, cannot fail and does not touch memory.
        let parent = unsafe { libc::getppid() };
        if credentials.uid == 0 && credentials.pid == parent {
            Ok(())
        } else {
            Err(invalid("HOST_IPC_PEER_CREDENTIALS"))
        }
    }
}

impl AsRawFd for Channel {
    fn as_raw_fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }
}

fn named_address(path: &Path) -> Result<(libc::sockaddr_un, libc::socklen_t)> {
    // SAFETY: Unix socket addresses are plain integer/byte buffers with a valid zero value.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    let bytes = path.as_os_str().as_bytes();
    if !path.is_absolute() || bytes.contains(&0) || bytes.len() >= address.sun_path.len() {
        return Err(invalid("HOST_IPC_SOCKET_PATH"));
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (byte, slot) in bytes.iter().zip(&mut address.sun_path) {
        *slot = *byte as libc::c_char;
    }
    let length = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
    Ok((address, length as libc::socklen_t))
}

fn socket_address(socket: &OwnedFd, peer: bool) -> Result<(libc::sockaddr_un, libc::socklen_t)> {
    // SAFETY: the writable sockaddr and length stay live during the query.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    let mut length = size_of::<libc::sockaddr_un>() as libc::socklen_t;
    let query = if peer {
        libc::getpeername
    } else {
        libc::getsockname
    };
    let status = unsafe {
        query(
            socket.as_raw_fd(),
            std::ptr::from_mut(&mut address).cast(),
            &mut length,
        )
    };
    if status < 0 {
        return Err(invalid("HOST_IPC_PEER_NAME"));
    }
    Ok((address, length))
}

fn check_named(socket: &OwnedFd, path: &Path, peer: bool) -> Result<()> {
    let (expected, expected_len) = named_address(path)?;
    let (actual, actual_len) = socket_address(socket, peer)?;
    if actual_len != expected_len
        || actual.sun_family != expected.sun_family
        || actual.sun_path != expected.sun_path
    {
        return Err(invalid("HOST_IPC_PEER_NAME"));
    }
    Ok(())
}

fn peer_credentials(socket: &OwnedFd) -> Result<libc::ucred> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the writable ucred and its length stay live throughout the query.
    let status = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::from_mut(&mut credentials).cast(),
            &mut length,
        )
    };
    if status < 0 || length as usize != size_of::<libc::ucred>() || credentials.pid <= 0 {
        return Err(invalid("HOST_IPC_PEER_CREDENTIALS"));
    }
    Ok(credentials)
}

fn require_peer(socket: &OwnedFd, uid: u32, gid: u32) -> Result<()> {
    let credentials = peer_credentials(socket)?;
    if credentials.uid != uid || credentials.gid != gid {
        return Err(invalid("HOST_IPC_PEER_CREDENTIALS"));
    }
    Ok(())
}

/// Reads one integer socket option that the kernel returns as a `c_int`.
fn socket_option(socket: &OwnedFd, name: libc::c_int) -> Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut length = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: the writable integer and its length are valid for the call and `getsockopt` keeps
    // neither pointer.
    let queried = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            name,
            std::ptr::from_mut(&mut value).cast(),
            &mut length,
        )
    };
    if queried < 0 || length as usize != size_of::<libc::c_int>() {
        return Err(invalid("HOST_IPC_DESCRIPTOR"));
    }
    Ok(value)
}

/// Waits for one readiness event without ever extending the caller's absolute deadline.
///
/// `EINTR` and a poll timeout are not new budgets: the loop recomputes the remaining time from the
/// same `Instant`, so a signal storm cannot hold the caller longer than requested.
fn wait(socket: RawFd, events: libc::c_short, deadline: Instant) -> Result<()> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(invalid("HOST_IPC_TIMEOUT"));
        }
        let millis =
            libc::c_int::try_from(remaining.as_millis().max(1)).unwrap_or(libc::c_int::MAX);
        let mut descriptor = libc::pollfd {
            fd: socket,
            events,
            revents: 0,
        };
        // SAFETY: one valid `pollfd` with a millisecond timeout; `poll` keeps no pointer and does
        // not access the descriptor beyond readiness checks.
        let ready = unsafe { libc::poll(std::ptr::from_mut(&mut descriptor), 1, millis) };
        if ready < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(error.into());
        }
        if ready == 0 {
            continue;
        }
        if Instant::now() >= deadline {
            return Err(invalid("HOST_IPC_TIMEOUT"));
        }
        if descriptor.revents & libc::POLLNVAL != 0 {
            return Err(invalid("HOST_IPC_DESCRIPTOR"));
        }
        if descriptor.revents & events != 0 {
            return Ok(());
        }
        if descriptor.revents & (libc::POLLERR | libc::POLLHUP) != 0 {
            return Err(invalid("HOST_IPC_CLOSED"));
        }
        return Err(invalid("HOST_IPC_POLL"));
    }
}

/// Reports whether the peer of an already readable socket has hung up.
fn hung_up(socket: RawFd) -> bool {
    let mut descriptor = libc::pollfd {
        fd: socket,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid `pollfd` with a zero timeout; `poll` keeps no pointer and only reports
    // readiness.
    let ready = unsafe { libc::poll(std::ptr::from_mut(&mut descriptor), 1, 0) };
    ready > 0 && descriptor.revents & (libc::POLLHUP | libc::POLLERR) != 0
}

/// Serializes one value under the frame budget.
///
/// The bound applies while writing, not afterwards: a peer-supplied value that is too large stops
/// the serializer at the limit instead of allocating its full expansion first.
fn encode(value: &Value) -> Result<Vec<u8>> {
    let mut writer = Bounded {
        buffer: Vec::new(),
        limit: PAYLOAD_MAX,
        exceeded: false,
    };
    if serde_json::to_writer(&mut writer, value).is_err() {
        return Err(invalid(if writer.exceeded {
            "HOST_IPC_FRAME_TOO_LARGE"
        } else {
            "HOST_IPC_ENCODE"
        }));
    }
    Ok(writer.buffer)
}

/// A writer that refuses to grow past the frame budget.
struct Bounded {
    buffer: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl Write for Bounded {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.buffer.len().saturating_add(bytes.len()) > self.limit {
            self.exceeded = true;
            return Err(std::io::Error::other("HOST_IPC_FRAME_TOO_LARGE"));
        }
        self.buffer.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Writes one `SCM_RIGHTS` control message and returns the control length to declare.
fn write_descriptor(control: &mut Control, fd: RawFd) -> Result<usize> {
    if fd < 0 {
        return Err(invalid("HOST_IPC_DESCRIPTOR"));
    }
    let payload = size_of::<libc::c_int>();
    // SAFETY: `cmsghdr` is plain old data, so all zero is valid; the three members used below are
    // set explicitly and any padding stays zero.
    let mut header: libc::cmsghdr = unsafe { std::mem::zeroed() };
    // This header and single descriptor fit in socklen_t on both libc implementations.
    header.cmsg_len = (size_of::<libc::cmsghdr>() + payload) as _;
    header.cmsg_level = libc::SOL_SOCKET;
    header.cmsg_type = libc::SCM_RIGHTS;
    // SAFETY: the control buffer is zeroed, aligned for `cmsghdr` and large enough for one header
    // plus one `c_int`, so both writes stay inside `CONTROL_BYTES`.
    unsafe {
        std::ptr::write(control.0.as_mut_ptr().cast::<libc::cmsghdr>(), header);
        std::ptr::copy_nonoverlapping(
            fd.to_ne_bytes().as_ptr(),
            control.0.as_mut_ptr().add(size_of::<libc::cmsghdr>()),
            payload,
        );
    }
    Ok(SLOT_BYTES)
}

/// Parses the received control area and takes ownership of every `SCM_RIGHTS` descriptor in it.
///
/// Headers are validated one by one before their payload is believed: a header shorter than
/// `cmsghdr`, one that runs past the area, a foreign level or type, and a payload that is not a
/// whole number of descriptors all make the area malformed. Walking stops at the first fault, and
/// the descriptors adopted up to that point are returned together with the verdict — the caller
/// closes them either way, so a malformed area cannot leak one. A descriptor number that is not
/// open is treated the same way, without closing a number that was never handed over.
#[allow(clippy::unnecessary_cast)] // libc uses different control length types on glibc and musl.
fn parse_control(control: &Control, controllen: usize) -> (Vec<OwnedFd>, bool) {
    let mut descriptors = Vec::new();
    // The kernel never reports more control bytes than the buffer it was given. A larger length is
    // therefore corrupt metadata, refused without reading the area at all.
    if controllen > CONTROL_BYTES {
        return (descriptors, true);
    }
    let mut malformed = false;
    let base = control.0.as_ptr();
    let mut offset = 0usize;
    while !malformed && offset + size_of::<libc::cmsghdr>() <= controllen {
        // SAFETY: any complete header lies inside the control buffer and `read_unaligned` accepts
        // any alignment, so no reference is created here.
        let header = unsafe { std::ptr::read_unaligned(base.add(offset).cast::<libc::cmsghdr>()) };
        let length = header.cmsg_len as usize;
        if length < size_of::<libc::cmsghdr>()
            || length > controllen - offset
            || header.cmsg_level != libc::SOL_SOCKET
            || header.cmsg_type != libc::SCM_RIGHTS
        {
            malformed = true;
            break;
        }
        let data = length - size_of::<libc::cmsghdr>();
        if data == 0 || !data.is_multiple_of(size_of::<libc::c_int>()) {
            malformed = true;
            break;
        }
        for index in 0..data / size_of::<libc::c_int>() {
            let start = offset + size_of::<libc::cmsghdr>() + index * size_of::<libc::c_int>();
            // SAFETY: the descriptor bytes lie inside the validated payload of this header.
            let fd = unsafe { std::ptr::read_unaligned(base.add(start).cast::<libc::c_int>()) };
            match take_descriptor(fd) {
                Ok(descriptor) => descriptors.push(descriptor),
                Err(_) => {
                    malformed = true;
                    break;
                }
            }
        }
        offset += cmsg_align(length);
    }
    (descriptors, malformed)
}

/// Takes ownership of one descriptor the kernel installed for a received `SCM_RIGHTS` message.
fn take_descriptor(fd: libc::c_int) -> Result<OwnedFd> {
    if fd < 0 {
        return Err(invalid("HOST_IPC_CONTROL"));
    }
    // SAFETY: `fcntl` only inspects the descriptor table. A negative result proves nothing is open
    // under this number, so no descriptor is claimed and nothing is closed in that case.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(invalid("HOST_IPC_CONTROL"));
    }
    // `MSG_CMSG_CLOEXEC` already set the flag; restoring it here keeps the invariant even if a
    // kernel or wrapper ignored that flag.
    if flags & libc::FD_CLOEXEC == 0 {
        // SAFETY: the number was just shown to be an open descriptor and `F_SETFD` only changes its
        // descriptor flags.
        let applied = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
        if applied < 0 {
            // SAFETY: the kernel installed this descriptor for the frame just received and nothing
            // else owns it, so closing it here is the only way not to leak it.
            unsafe { libc::close(fd) };
            return Err(invalid("HOST_IPC_DESCRIPTOR"));
        }
    }
    // SAFETY: the kernel installed exactly this open descriptor into this process for the frame
    // just received, and it is owned nowhere else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        ffi::OsStr,
        fs::File,
        os::{fd::IntoRawFd, unix::fs::MetadataExt},
        time::Duration,
    };

    /// A deadline far enough away that only a real bug can reach it.
    fn moment() -> Instant {
        Instant::now() + Duration::from_secs(10)
    }

    fn code<T>(result: Result<T>) -> &'static str {
        match result {
            Err(Error::Invalid(code)) => code,
            Err(other) => panic!("unexpected error: {other:?}"),
            Ok(_) => panic!("expected a refusal"),
        }
    }

    /// Asserts that one control area is refused and that nothing was adopted from it.
    fn refused_control(area: &Control, length: usize) {
        let (descriptors, malformed) = parse_control(area, length);
        assert!(malformed, "control area was accepted");
        assert!(descriptors.is_empty(), "descriptors were adopted");
    }

    /// A control area wider than the receiver's, so that a peer can make the kernel truncate it.
    #[repr(align(8))]
    struct Wide([u8; 4 * CONTROL_BYTES]);

    /// Sends one record exactly as a peer chooses, including records this module never produces.
    ///
    /// All descriptors travel in one `SCM_RIGHTS` header, which is the shape the kernel produces
    /// on the receiving side regardless of how many headers the sender wrote.
    fn raw_send(socket: RawFd, record: &[u8], descriptors: &[RawFd]) {
        let payload = std::mem::size_of_val(descriptors);
        let mut control = Wide([0u8; 4 * CONTROL_BYTES]);
        assert!(size_of::<libc::cmsghdr>() + payload <= control.0.len());
        if !descriptors.is_empty() {
            // SAFETY: `cmsghdr` is plain old data; the three members used are set explicitly.
            let mut header: libc::cmsghdr = unsafe { std::mem::zeroed() };
            header.cmsg_len = (size_of::<libc::cmsghdr>() + payload) as _;
            header.cmsg_level = libc::SOL_SOCKET;
            header.cmsg_type = libc::SCM_RIGHTS;
            // SAFETY: the control buffer is aligned, zeroed and large enough for the header and the
            // whole descriptor payload asserted above.
            unsafe {
                std::ptr::write(control.0.as_mut_ptr().cast::<libc::cmsghdr>(), header);
                for (index, fd) in descriptors.iter().enumerate() {
                    std::ptr::copy_nonoverlapping(
                        fd.to_ne_bytes().as_ptr(),
                        control
                            .0
                            .as_mut_ptr()
                            .add(size_of::<libc::cmsghdr>() + index * size_of::<libc::c_int>()),
                        size_of::<libc::c_int>(),
                    );
                }
            }
        }
        let mut iovec = [libc::iovec {
            iov_base: record.as_ptr().cast_mut().cast(),
            iov_len: record.len(),
        }];
        // SAFETY: `msghdr` is plain old data and all zero is a valid empty message.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = iovec.as_mut_ptr();
        message.msg_iovlen = iovec.len() as _;
        if !descriptors.is_empty() {
            message.msg_control = control.0.as_mut_ptr().cast();
            message.msg_controllen = cmsg_align(size_of::<libc::cmsghdr>() + payload) as _;
        }
        // SAFETY: live buffers for the call; `MSG_NOSIGNAL` keeps a vanished peer from raising
        // `SIGPIPE` in the test process.
        let sent =
            unsafe { libc::sendmsg(socket, &message, libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT) };
        let error = std::io::Error::last_os_error();
        assert_eq!(sent, record.len() as isize, "raw send failed: {error}");
    }

    /// Counts this process's descriptors that still refer to one socket. Only the test process's own
    /// descriptor table is read; nothing outside this process is inspected.
    fn open_duplicates(inode: u64) -> usize {
        let link = format!("socket:[{inode}]");
        std::fs::read_dir("/proc/self/fd")
            .expect("/proc/self/fd")
            .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
            .filter(|target| target.as_os_str() == OsStr::new(&link))
            .count()
    }

    fn inode_of(socket: RawFd) -> u64 {
        // SAFETY: `stat` is plain old data; `fstat` writes one into the live buffer.
        let mut status: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `socket` is live in this test and the buffer is writable and correctly sized.
        assert_eq!(unsafe { libc::fstat(socket, &mut status) }, 0);
        status.st_ino
    }

    fn raw_socket(kind: libc::c_int) -> RawFd {
        // SAFETY: `socket` has no pointer arguments and the family, type and protocol are constants.
        let fd = unsafe { libc::socket(libc::AF_UNIX, kind | libc::SOCK_CLOEXEC, 0) };
        assert!(fd >= 0, "socket: {}", std::io::Error::last_os_error());
        fd
    }

    fn raw_socketpair(kind: libc::c_int) -> [RawFd; 2] {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: a two-element array the kernel fills on success, and a constant socket type.
        let created = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                kind | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(
            created,
            0,
            "socketpair: {}",
            std::io::Error::last_os_error()
        );
        fds
    }

    #[test]
    fn pair_ends_are_close_on_exec_non_blocking_and_unnamed() {
        let (first, second) = Channel::pair().unwrap();
        for channel in [&first, &second] {
            let fd = channel.as_raw_fd();
            // SAFETY: descriptor flags only, on a descriptor opened by this test.
            let descriptor = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            // SAFETY: the same descriptor, status flags only.
            let status = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            assert!(descriptor >= 0 && status >= 0);
            assert_eq!(descriptor & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
            assert_eq!(status & libc::O_NONBLOCK, libc::O_NONBLOCK);
            // The shape and peer-name checks `from_inherited` applies hold for both ends; only the
            // peer credentials differ for a pair created inside one process.
            Channel::check_shape(&channel.socket).unwrap();
            Channel::check_name(&channel.socket).unwrap();
        }
        assert!(Channel::check_credentials(&first.socket).is_err());
    }

    #[test]
    fn activation_channel_authenticates_both_sides_and_transfers_a_descriptor() {
        let nonce = u64::from_be_bytes(bee_core::random().unwrap());
        let directory = std::env::temp_dir().join(format!("bee-activation-{nonce:016x}"));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("host.sock");
        let (address, length) = named_address(&path).unwrap();
        // SAFETY: this test owns the newly opened descriptor and supplies a live sockaddr.
        let listener = unsafe { OwnedFd::from_raw_fd(raw_socket(libc::SOCK_SEQPACKET)) };
        assert_eq!(
            unsafe {
                libc::bind(
                    listener.as_raw_fd(),
                    std::ptr::from_ref(&address).cast(),
                    length,
                )
            },
            0
        );
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 4) }, 0);
        let accept = || {
            // SAFETY: the listener is live and only accepts after a local connect in this test.
            let fd = unsafe {
                libc::accept4(
                    listener.as_raw_fd(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    libc::SOCK_CLOEXEC,
                )
            };
            assert!(fd >= 0);
            // SAFETY: the successful accept returned a fresh descriptor.
            unsafe { OwnedFd::from_raw_fd(fd) }
        };
        // SAFETY: these calls only read the test process's kernel credentials.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        assert_eq!(
            code(Channel::connect(&path, uid ^ 1, gid)),
            "HOST_IPC_PEER_CREDENTIALS"
        );
        drop(accept());
        let client = Channel::connect(&path, uid, gid).unwrap();
        assert_eq!(
            code(Channel::from_accepted(accept(), &path, uid, gid ^ 1)),
            "HOST_IPC_PEER_CREDENTIALS"
        );
        assert_eq!(code(client.check_alive()), "HOST_IPC_CLOSED");

        let client = Channel::connect(&path, uid, gid).unwrap();
        let server = Channel::from_accepted(accept(), &path, uid, gid).unwrap();
        let null = File::open("/dev/null").unwrap();
        server
            .send(
                &serde_json::json!({"op": "tun"}),
                Some(null.as_raw_fd()),
                moment(),
            )
            .unwrap();
        client.check_alive().unwrap();
        let (reply, descriptor) = client.recv(moment()).unwrap();
        assert_eq!(reply["op"], "tun");
        assert_eq!(
            File::from(descriptor.unwrap()).metadata().unwrap().rdev(),
            null.metadata().unwrap().rdev()
        );
        drop(server);
        assert_eq!(code(client.check_alive()), "HOST_IPC_CLOSED");
        drop(listener);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn one_frame_round_trips_in_both_directions() {
        let (parent, child) = Channel::pair().unwrap();
        let request =
            serde_json::json!({"op": "materialize", "version": 7, "addresses": ["10.0.0.1"]});
        parent.send(&request, None, moment()).unwrap();
        let (received, descriptor) = child.recv(moment()).unwrap();
        assert_eq!(received, request);
        assert!(descriptor.is_none());

        let reply = serde_json::json!({"ok": true, "version": 7});
        child.send(&reply, None, moment()).unwrap();
        let (received, descriptor) = parent.recv(moment()).unwrap();
        assert_eq!(received, reply);
        assert!(descriptor.is_none());

        // Several frames stay in order.
        for index in 0..4u32 {
            parent
                .send(&serde_json::json!({"index": index}), None, moment())
                .unwrap();
        }
        for index in 0..4u32 {
            assert_eq!(
                child.recv(moment()).unwrap().0,
                serde_json::json!({"index": index})
            );
        }
    }

    #[test]
    fn one_descriptor_is_handed_over_close_on_exec() {
        let (parent, child) = Channel::pair().unwrap();
        let null = File::open("/dev/null").unwrap();
        let expected = null.metadata().unwrap();
        parent
            .send(
                &serde_json::json!({"op": "handoff"}),
                Some(null.as_raw_fd()),
                moment(),
            )
            .unwrap();
        let (value, descriptor) = child.recv(moment()).unwrap();
        assert_eq!(value, serde_json::json!({"op": "handoff"}));
        let received = File::from(descriptor.expect("one descriptor"));
        let actual = received.metadata().unwrap();
        // The same object arrived, not a lookalike: `/dev/null` is identified by device and inode.
        assert_eq!(
            (actual.dev(), actual.ino()),
            (expected.dev(), expected.ino())
        );
        // SAFETY: descriptor flags only, on the descriptor this test now owns.
        let flags = unsafe { libc::fcntl(received.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0);
        assert_eq!(flags & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
        // The sender keeps its own copy.
        assert!(null.metadata().is_ok());
    }

    #[test]
    fn oversize_values_are_refused_before_they_take_memory() {
        let (parent, child) = Channel::pair().unwrap();
        let oversized = Value::String("a".repeat(FRAME_MAX));
        assert_eq!(
            code(parent.send(&oversized, None, moment())),
            "HOST_IPC_FRAME_TOO_LARGE"
        );
        // A value whose JSON body is exactly the budget is still a valid frame.
        let exact = Value::String("a".repeat(PAYLOAD_MAX - 2));
        parent.send(&exact, None, moment()).unwrap();
        assert_eq!(child.recv(moment()).unwrap().0, exact);
    }

    #[test]
    fn truncated_malformed_and_empty_records_are_refused() {
        let (parent, child) = Channel::pair().unwrap();

        // A record larger than the receive buffer arrives truncated; its header is never believed.
        let mut oversized = vec![0u8; FRAME_MAX + 1024];
        let declared = u32::try_from(PAYLOAD_MAX + 1).unwrap();
        oversized[..HEADER].copy_from_slice(&declared.to_be_bytes());
        raw_send(parent.as_raw_fd(), &oversized, &[]);
        assert_eq!(code(child.recv(moment())), "HOST_IPC_TRUNCATED");

        // A record shorter than the length field.
        raw_send(parent.as_raw_fd(), b"{}", &[]);
        assert_eq!(code(child.recv(moment())), "HOST_IPC_MALFORMED_FRAME");

        // A zero body length.
        raw_send(parent.as_raw_fd(), &0u32.to_be_bytes(), &[]);
        assert_eq!(code(child.recv(moment())), "HOST_IPC_EMPTY_FRAME");

        // A header that announces more than the record carries.
        let mut lying = Vec::new();
        lying.extend_from_slice(&64u32.to_be_bytes());
        lying.extend_from_slice(b"{}");
        raw_send(parent.as_raw_fd(), &lying, &[]);
        assert_eq!(code(child.recv(moment())), "HOST_IPC_MALFORMED_FRAME");

        // Trailing bytes are not an extension point.
        let mut trailing = Vec::new();
        trailing.extend_from_slice(&2u32.to_be_bytes());
        trailing.extend_from_slice(b"{}x");
        raw_send(parent.as_raw_fd(), &trailing, &[]);
        assert_eq!(code(child.recv(moment())), "HOST_IPC_MALFORMED_FRAME");

        // A well-formed frame with malformed JSON.
        let mut broken = Vec::new();
        broken.extend_from_slice(&2u32.to_be_bytes());
        broken.extend_from_slice(b"{\"");
        raw_send(parent.as_raw_fd(), &broken, &[]);
        assert_eq!(code(child.recv(moment())), "HOST_IPC_JSON");

        // Nothing was left behind: the channel is still usable.
        parent
            .send(&serde_json::json!({"op": "ping"}), None, moment())
            .unwrap();
        assert_eq!(
            child.recv(moment()).unwrap().0,
            serde_json::json!({"op": "ping"})
        );
    }

    #[test]
    fn a_refused_frame_closes_the_descriptors_that_came_with_it() {
        let (parent, child) = Channel::pair().unwrap();
        let (first, second) = Channel::pair().unwrap();
        let inode = inode_of(first.as_raw_fd());
        assert_eq!(open_duplicates(inode), 1);

        let mut frame = Vec::new();
        frame.extend_from_slice(&2u32.to_be_bytes());
        frame.extend_from_slice(b"{}");
        raw_send(
            parent.as_raw_fd(),
            &frame,
            &[first.as_raw_fd(), second.as_raw_fd()],
        );
        assert_eq!(code(child.recv(moment())), "HOST_IPC_MULTIPLE_FDS");
        // The refused copy was closed, so only the test's own descriptor remains.
        assert_eq!(open_duplicates(inode), 1);

        // Malformed JSON is refused for the same reason, with its descriptor dropped as well.
        let mut broken = Vec::new();
        broken.extend_from_slice(&4u32.to_be_bytes());
        broken.extend_from_slice(b"{\"a\"");
        raw_send(parent.as_raw_fd(), &broken, &[first.as_raw_fd()]);
        assert_eq!(code(child.recv(moment())), "HOST_IPC_JSON");
        assert_eq!(open_duplicates(inode), 1);
    }

    #[test]
    fn an_empty_record_also_releases_received_descriptors() {
        let (parent, child) = Channel::pair().unwrap();
        let (first, _second) = Channel::pair().unwrap();
        let inode = inode_of(first.as_raw_fd());
        assert_eq!(open_duplicates(inode), 1);
        raw_send(parent.as_raw_fd(), b"", &[first.as_raw_fd()]);
        assert_eq!(code(child.recv(moment())), "HOST_IPC_EMPTY_FRAME");
        assert_eq!(open_duplicates(inode), 1);
    }

    #[test]
    fn truncated_control_data_is_refused_without_keeping_descriptors() {
        let (parent, child) = Channel::pair().unwrap();
        let (first, _second) = Channel::pair().unwrap();
        let inode = inode_of(first.as_raw_fd());
        assert_eq!(open_duplicates(inode), 1);
        // More descriptors than the receiver's control area can describe: the kernel keeps the
        // ones that fit, closes the rest and flags the record.
        const MANY: usize = 64;
        let needed = cmsg_align(size_of::<libc::cmsghdr>() + MANY * size_of::<libc::c_int>());
        assert!(needed > CONTROL_BYTES, "the record must really overflow");
        raw_send(parent.as_raw_fd(), b"....", &[first.as_raw_fd(); MANY]);
        assert_eq!(code(child.recv(moment())), "HOST_IPC_CONTROL_TRUNCATED");
        // Whatever did arrive was dropped with the refused frame; only the test's copy remains.
        assert_eq!(open_duplicates(inode), 1);
    }

    #[test]
    fn a_closed_peer_is_reported_on_both_sides() {
        let (parent, child) = Channel::pair().unwrap();
        drop(child);
        assert_eq!(code(parent.recv(moment())), "HOST_IPC_CLOSED");

        let (parent, child) = Channel::pair().unwrap();
        drop(child);
        assert_eq!(
            code(parent.send(&serde_json::json!({"op": "ping"}), None, moment())),
            "HOST_IPC_CLOSED"
        );
    }

    #[test]
    fn the_receive_deadline_is_absolute() {
        let (parent, child) = Channel::pair().unwrap();
        let started = Instant::now();
        assert_eq!(
            code(child.recv(Instant::now() + Duration::from_millis(50))),
            "HOST_IPC_TIMEOUT"
        );
        assert!(started.elapsed() >= Duration::from_millis(50));
        // A deadline already in the past fails at once, and a record queued afterwards is still
        // available to a later call with a usable deadline.
        parent
            .send(&serde_json::json!({"op": "late"}), None, moment())
            .unwrap();
        assert_eq!(code(child.recv(started)), "HOST_IPC_TIMEOUT");
        assert_eq!(
            child.recv(moment()).unwrap().0,
            serde_json::json!({"op": "late"})
        );
    }

    #[test]
    fn the_send_deadline_is_absolute() {
        let (parent, _child) = Channel::pair().unwrap();
        let buffer: libc::c_int = 4096;
        // SAFETY: a live socket and a readable four-byte integer with its exact length.
        let applied = unsafe {
            libc::setsockopt(
                parent.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                std::ptr::from_ref(&buffer).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(
            applied,
            0,
            "setsockopt: {}",
            std::io::Error::last_os_error()
        );
        // A tiny queue fills up quickly; the frame that finds it full waits once, then times out
        // under the deadline it was given instead of retrying forever.
        let started = Instant::now();
        let mut refused = false;
        for _ in 0..128 {
            let deadline = started + Duration::from_millis(20);
            match parent.send(&Value::String("x".repeat(512)), None, deadline) {
                Err(Error::Invalid("HOST_IPC_TIMEOUT")) => {
                    refused = true;
                    break;
                }
                Err(other) => panic!("unexpected error: {other:?}"),
                Ok(()) => continue,
            }
        }
        assert!(refused, "the peer queue never filled");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn inherited_descriptors_are_verified_and_closed_on_every_refusal() {
        // Only the refusal paths are reachable without a root parent: accepting an inherited end
        // requires `SO_PEERCRED` uid 0 with pid equal to `getppid()`, which is exactly what these
        // tests must not pretend to be.
        // A plain file is not a channel, and the transferred descriptor is closed.
        let file = File::open("/dev/null").unwrap();
        let raw = file.into_raw_fd();
        // SAFETY: `raw` came from `into_raw_fd` and this call takes its only ownership.
        assert_eq!(
            code(unsafe { Channel::from_inherited(raw) }),
            "HOST_IPC_DESCRIPTOR"
        );
        // SAFETY: a descriptor number only; `EBADF` proves the refused call already closed it.
        let status = unsafe { libc::fcntl(raw, libc::F_GETFD) };
        assert_eq!(status, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EBADF)
        );

        // A stream socketpair has the wrong type.
        let stream = raw_socketpair(libc::SOCK_STREAM);
        // SAFETY: `stream[0]` is uniquely owned here and handed over exactly once.
        assert_eq!(
            code(unsafe { Channel::from_inherited(stream[0]) }),
            "HOST_IPC_SOCKET_SHAPE"
        );
        // SAFETY: `stream[1]` is still owned by this test.
        unsafe { libc::close(stream[1]) };

        // A real seqpacket end created by this process is not a root parent's end: its recorded
        // peer is this process, never the parent `from_inherited` requires.
        let seqpacket = raw_socketpair(libc::SOCK_SEQPACKET);
        // SAFETY: `seqpacket[0]` is uniquely owned here and handed over exactly once.
        assert_eq!(
            code(unsafe { Channel::from_inherited(seqpacket[0]) }),
            "HOST_IPC_PEER_CREDENTIALS"
        );
        // SAFETY: `seqpacket[1]` is still owned by this test.
        unsafe { libc::close(seqpacket[1]) };

        // An end whose peer carries a bound address is reachable from outside the pair.
        let named = named_peer_end();
        // SAFETY: the connected client end is uniquely owned here and handed over exactly once.
        assert_eq!(
            code(unsafe { Channel::from_inherited(named) }),
            "HOST_IPC_PEER_NAME"
        );

        // A negative number is refused without touching the descriptor table.
        // SAFETY: no descriptor is transferred; the call must not close anything.
        assert_eq!(
            code(unsafe { Channel::from_inherited(-1) }),
            "HOST_IPC_DESCRIPTOR"
        );
    }

    /// Returns one seqpacket client end connected to an abstract-named listener, so that its peer
    /// really carries a name. Abstract addresses need no path, no privilege and no network setup.
    fn named_peer_end() -> RawFd {
        // SAFETY: `sockaddr_un` is plain old data and all zero is a valid value.
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        // The listener is process-local and short-lived, so pid plus a call counter is unique enough
        // for an abstract name while still needing no filesystem path.
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name = format!("bee-ipc-{}-{serial}", std::process::id());
        for (dst, src) in address.sun_path[1..].iter_mut().zip(name.bytes()) {
            *dst = src as libc::c_char;
        }
        let length = (size_of::<libc::sa_family_t>() + 1 + name.len()) as libc::socklen_t;
        let listener = raw_socket(libc::SOCK_SEQPACKET);
        // SAFETY: `address` is a live abstract address of exactly `length` bytes and `listener` is
        // a live socket.
        let bound = unsafe { libc::bind(listener, std::ptr::from_ref(&address).cast(), length) };
        assert_eq!(bound, 0, "bind: {}", std::io::Error::last_os_error());
        // SAFETY: `listener` is a live socket that was just bound.
        assert_eq!(unsafe { libc::listen(listener, 1) }, 0);
        let client = raw_socket(libc::SOCK_SEQPACKET);
        // SAFETY: `address` stays live for the call and `client` is a live unconnected socket.
        let connected =
            unsafe { libc::connect(client, std::ptr::from_ref(&address).cast(), length) };
        assert_eq!(connected, 0, "connect: {}", std::io::Error::last_os_error());
        // SAFETY: the listener is live, blocking, and the connection made above is already queued.
        let accepted =
            unsafe { libc::accept(listener, std::ptr::null_mut(), std::ptr::null_mut()) };
        assert!(accepted >= 0, "accept: {}", std::io::Error::last_os_error());
        // SAFETY: both descriptors were created by this test and are transferred nowhere.
        unsafe {
            libc::close(listener);
            libc::close(accepted);
        }
        client
    }

    #[test]
    fn malformed_control_headers_are_refused() {
        let mut control = Control([0u8; CONTROL_BYTES]);
        let control_length = SLOT_BYTES;
        let whole = size_of::<libc::cmsghdr>() + size_of::<libc::c_int>();

        /// Writes one arbitrary control header, including headers a real kernel never produces.
        fn write(control: &mut Control, length: usize, level: libc::c_int, kind: libc::c_int) {
            // SAFETY: `cmsghdr` is plain old data; the three members used are set explicitly.
            let mut header: libc::cmsghdr = unsafe { std::mem::zeroed() };
            header.cmsg_len = length as _;
            header.cmsg_level = level;
            header.cmsg_type = kind;
            // SAFETY: the header fits in the aligned control buffer, which is zeroed.
            unsafe { std::ptr::write(control.0.as_mut_ptr().cast::<libc::cmsghdr>(), header) };
            // SAFETY: one zeroed `c_int` payload follows the header, inside the same buffer.
            unsafe {
                std::ptr::write(
                    control
                        .0
                        .as_mut_ptr()
                        .add(size_of::<libc::cmsghdr>())
                        .cast::<libc::c_int>(),
                    0,
                )
            };
        }

        // An empty control area is valid.
        let (descriptors, malformed) = parse_control(&control, 0);
        assert!(descriptors.is_empty() && !malformed);

        // A header shorter than `cmsghdr`.
        write(
            &mut control,
            size_of::<libc::cmsghdr>() - 1,
            libc::SOL_SOCKET,
            libc::SCM_RIGHTS,
        );
        refused_control(&control, control_length);

        // A header that runs past the control area.
        write(&mut control, 4096, libc::SOL_SOCKET, libc::SCM_RIGHTS);
        refused_control(&control, control_length);

        // A foreign type or level.
        write(&mut control, whole, libc::SOL_SOCKET, libc::SCM_CREDENTIALS);
        refused_control(&control, control_length);
        write(&mut control, whole, libc::IPPROTO_IP, libc::SCM_RIGHTS);
        refused_control(&control, control_length);

        // A payload that is not a whole number of descriptors.
        write(
            &mut control,
            size_of::<libc::cmsghdr>() + 3,
            libc::SOL_SOCKET,
            libc::SCM_RIGHTS,
        );
        refused_control(&control, control_length);

        // A payload with no descriptor at all.
        write(
            &mut control,
            size_of::<libc::cmsghdr>(),
            libc::SOL_SOCKET,
            libc::SCM_RIGHTS,
        );
        refused_control(&control, control_length);

        // A descriptor number that is not open is refused; nothing is closed on that path.
        // SAFETY: `cmsghdr` is plain old data; the three members used are set explicitly.
        let mut header: libc::cmsghdr = unsafe { std::mem::zeroed() };
        header.cmsg_len = whole as _;
        header.cmsg_level = libc::SOL_SOCKET;
        header.cmsg_type = libc::SCM_RIGHTS;
        for fd in [-1, libc::c_int::MAX] {
            // SAFETY: the header plus one payload fit in the aligned control buffer.
            unsafe {
                std::ptr::write(control.0.as_mut_ptr().cast::<libc::cmsghdr>(), header);
                std::ptr::write(
                    control
                        .0
                        .as_mut_ptr()
                        .add(size_of::<libc::cmsghdr>())
                        .cast::<libc::c_int>(),
                    fd,
                );
            }
            refused_control(&control, control_length);
        }

        // A control length beyond the buffer is refused before reading.
        refused_control(&control, CONTROL_BYTES + 1);
    }

    #[test]
    fn a_negative_descriptor_argument_is_refused_before_sending() {
        let (parent, _child) = Channel::pair().unwrap();
        assert_eq!(
            code(parent.send(&serde_json::json!({}), Some(-1), moment())),
            "HOST_IPC_DESCRIPTOR"
        );
    }
}
