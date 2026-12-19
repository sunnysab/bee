//! Linux 非阻塞 TUN：关闭最后一个文件描述符后由内核移除设备。
//!
//! 宿主成员在当前 network namespace 独占创建设备并校验读写格式；地址和路由由宿主资源模块安装。
//! 独立 Guest 和测试工具保留经验证的隔离 namespace 入口。
//!
//! Offload is a device contract, not a per-packet hope. A device created with `vnet` carries one
//! ten-byte little-endian `virtio_net_hdr` before every frame in both directions, and only such a
//! device is asked for checksum and TCP segmentation offload. Every frame read from it is checked
//! against that header before anything is handed out: either one plain packet whose checksum is
//! completed, or the segments of one super packet, each of which then goes through flow lookup,
//! authorization and scheduling on its own. A header this module does not complete is refused
//! instead of being treated as a plain packet.
//!
//! Linux-only (`ifreq` layout and the ioctls), registered under `cfg(target_os = "linux")`.
use bee_core::{DecodeError, Error, HostError, Result};
use std::{
    collections::VecDeque,
    fs::{File, OpenOptions},
    io::{ErrorKind, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::OpenOptionsExt,
    },
};

/// IPv6 最低 MTU 和出口未知时的保守回退值。
pub const MTU: usize = bee_core::packetizer::DEFAULT_INNER_MTU;

const DEVICE: &str = "/dev/net/tun";
/// `IFNAMSIZ` is 16 including the NUL, so a usable name is at most 15 bytes.
const NAME_MAX: usize = 15;
/// Linux `uapi/linux/if_tun.h` flags: an L3 device with no 4-byte packet-information prefix.
/// Kept local instead of taking them from `libc`, whose flag constants are not guaranteed on
/// every release; these are values, not layout, so nothing here hand-writes a struct.
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;
const IFF_TUN_EXCL: libc::c_short = 0x8000u16 as libc::c_short;
/// The device carries a `virtio_net_hdr` in both directions. The kernel keeps the header length
/// configurable, so it is set and read back instead of being assumed.
const IFF_VNET_HDR: libc::c_short = 0x4000;
/// `sizeof(struct virtio_net_hdr)` for a version-1 device: ten bytes, little endian.
const VNET_HDR: usize = 10;
/// The largest super packet a `gso_max_size` of 65536 can produce. The read buffer is one header
/// above it, so a longer frame is refused rather than silently truncated into a shorter packet.
const SUPER_MAX: usize = 65536;
/// The smallest slice this module re-segments into. A sender that declares a narrower segment is
/// refused, so the segment bound below can never be decided by the peer.
const MIN_SLICE: usize = 128;
/// How many frames one read may examine while dropping the ones it refuses. Bounded so a device
/// that keeps producing unhandled frames cannot pin the caller inside a single read.
const MAX_REFUSED_SCAN: usize = 8;
/// Most segments one super packet may be cut into. Derived from the frame and slice bounds rather
/// than guessed, so no accepted frame can ever exceed it: `SUPER_MAX / MIN_SLICE`, rounded up.
const MAX_SEGMENTS: usize = SUPER_MAX.div_ceil(MIN_SLICE);

// `uapi/linux/virtio_net.h` header flags. Only `NEEDS_CSUM` is completed here; every other flag
// describes a device, an aggregation or a validation this pipeline does not implement.
const NEEDS_CSUM: u8 = 1;
const DATA_VALID: u8 = 2;
const RSC: u8 = 4;
const UDP_TUNNEL: u8 = 8;
/// The flags above are the whole vocabulary; anything else is a header from a newer device.
const KNOWN_FLAGS: u8 = NEEDS_CSUM | DATA_VALID | RSC | UDP_TUNNEL;
/// Flags that make the packet something other than a plain one this module completes itself.
const UNSUPPORTED_FLAGS: u8 = DATA_VALID | RSC | UDP_TUNNEL;
// `virtio_net_hdr.gso_type`: the plain type plus the only two offloads accepted here.
const GSO_NONE: u8 = 0;
const GSO_TCPV4: u8 = 1;
const GSO_TCPV6: u8 = 4;

const TCP_PROTOCOL: u8 = 6;
/// Offset of the TCP checksum field inside the TCP header.
const TCP_CSUM_OFFSET: usize = 16;
#[cfg(test)]
const TCP_FIN: u8 = 0x01;
#[cfg(test)]
const TCP_PSH: u8 = 0x08;
#[cfg(test)]
const TCP_CWR: u8 = 0x80;
/// `TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6`: complete a checksum and segment TCP for both families.
const TUN_OFFLOAD: u32 = 0x07;

#[derive(Debug)]
pub struct Tun {
    file: Option<crate::socket::Io<File>>,
    name: String,
    mtu: usize,
    owned_identity: Option<(u32, u64)>,
    /// The device was created with, and is verified to still have, the ten-byte offload header.
    vnet: bool,
    /// Segments cut from one super packet, handed out before the next read.
    segments: VecDeque<Vec<u8>>,
    /// 收发复用一个帧缓冲区，分段和返回给调用方的包独立持有数据。
    scratch: Vec<u8>,
    /// Frames refused before any packet was handed out. A refused frame is dropped and counted,
    /// never escalated into a process-level error, so one bad frame cannot end the member.
    rejected: u64,
    /// Set when this handle consumed a frame since the last [`Tun::take_progress`], whether that
    /// frame became packets or was refused. A caller that treats `Ok(None)` as "the queue is
    /// empty" must consult this: refusing a frame also returns `Ok(None)`, and the two cases mean
    /// different things to a caller that only drops its stale state on a genuinely empty read.
    progressed: bool,
}

impl Tun {
    /// Creates the configured device. Requires `CAP_NET_ADMIN` in the current namespace, i.e. only
    /// inside the owned lab namespace; the name must be a caller-chosen constant, never remote
    /// input, and an empty name (kernel-chosen) is refused.
    pub fn open(name: &str) -> std::io::Result<Self> {
        // 隔离环境没有已知的成员 UDP 出口，使用保守回退值。
        let mtu = MTU;
        Ok(Self {
            file: Some(create_file(name, false, false, mtu)?.into()),
            name: name.to_owned(),
            mtu,
            owned_identity: None,
            vnet: false,
            segments: VecDeque::new(),
            scratch: Vec::new(),
            rejected: 0,
            progressed: false,
        })
    }

    #[doc(hidden)]
    pub fn test_pair() -> std::io::Result<(Self, std::os::unix::net::UnixDatagram)> {
        Self::test_pair_with(false)
    }

    #[doc(hidden)]
    pub fn test_pair_with(vnet: bool) -> std::io::Result<(Self, std::os::unix::net::UnixDatagram)> {
        let (device, peer) = std::os::unix::net::UnixDatagram::pair()?;
        device.set_nonblocking(true)?;
        peer.set_nonblocking(true)?;
        Ok((
            Self::test_device(File::from(OwnedFd::from(device)), "test-pair", vnet),
            peer,
        ))
    }

    /// Wraps an already open descriptor for tests only: no ioctl runs here, so a real-device test
    /// can reuse the parse path on a device that `create_file` created for it.
    #[doc(hidden)]
    pub fn test_device(file: File, name: &str, vnet: bool) -> Self {
        Self {
            file: Some(file.into()),
            name: name.to_owned(),
            mtu: MTU,
            owned_identity: None,
            vnet,
            segments: VecDeque::new(),
            scratch: Vec::new(),
            rejected: 0,
            progressed: false,
        }
    }

    /// Opens a nonpersistent TUN in a verified live sibling owned by this harness's parent.
    /// The caller must keep that child alive and configure routes only in its namespace.
    pub fn open_in_owned_namespace(pid: u32, inode: u64, name: &str) -> Result<Self> {
        check_name(name)?;
        let name = name.to_owned();
        in_owned_namespace(pid, inode, move || Ok(Tun::open(&name)?))
    }

    /// 核对独占设备的 ifindex、名称和实际 GSO 格式，再接入本地包循环。
    pub fn from_owned_file(file: File, name: &str, index: u32, vnet: bool) -> Result<Self> {
        let mut tun = Self::from_file(file, name, index, vnet)?;
        tun.owned_identity = Some((index, current_netns_inode()?));
        Ok(tun)
    }

    pub fn from_file(file: File, name: &str, index: u32, vnet: bool) -> Result<Self> {
        check_name(name)?;
        let mut actual = request(name);
        // SAFETY: the owned descriptor and writable ifreq stay live for this ioctl.
        if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNGETIFF, &mut actual) } < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: fcntl inspects the live owned descriptor without transferring ownership.
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        // SAFETY: same owned descriptor; no pointer argument is required for F_GETFD.
        let descriptor_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
        if flags < 0 || descriptor_flags < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: TUNGETIFF initialized the flags and a NUL-terminated IFNAMSIZ name.
        let matches = unsafe {
            actual.ifr_ifru.ifru_flags & (IFF_TUN | IFF_NO_PI) == IFF_TUN | IFF_NO_PI
                && (actual.ifr_ifru.ifru_flags & IFF_VNET_HDR != 0) == vnet
                && std::ffi::CStr::from_ptr(actual.ifr_name.as_ptr()).to_bytes() == name.as_bytes()
                && libc::if_nametoindex(actual.ifr_name.as_ptr()) == index
                && index != 0
                && flags & libc::O_NONBLOCK != 0
                && descriptor_flags & libc::FD_CLOEXEC != 0
        };
        if !matches {
            return Err(Error::Host(HostError::HostTunDescriptorMismatch));
        }
        match header_size(&file)? {
            Some(VNET_HDR) if vnet => {}
            None if !vnet => {}
            _ => return Err(Error::Host(HostError::HostTunVnetMismatch)),
        }
        Ok(Self {
            file: Some(file.into()),
            name: name.to_owned(),
            mtu: get_mtu(name)?,
            owned_identity: None,
            vnet,
            segments: VecDeque::new(),
            scratch: Vec::new(),
            rejected: 0,
            progressed: false,
        })
    }

    pub fn set_owned_mtu(&mut self, mtu: usize) -> Result<usize> {
        let (index, namespace) = self
            .owned_identity
            .ok_or(Error::Host(HostError::TunNotOwned))?;
        if current_netns_inode()? != namespace {
            return Err(Error::Host(HostError::TunNamespaceMismatch));
        }
        let file = self
            .file
            .as_ref()
            .ok_or(Error::Host(HostError::TunDeviceClosed))?;
        let mut actual = request(&self.name);
        // SAFETY: 文件描述符有效，内核向 ifreq 写入设备信息。
        if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNGETIFF, &mut actual) } < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: TUNGETIFF 已写入名称与标志，名称以 NUL 结尾。
        let matches = unsafe {
            std::ffi::CStr::from_ptr(actual.ifr_name.as_ptr()).to_bytes() == self.name.as_bytes()
                && actual.ifr_ifru.ifru_flags & (IFF_TUN | IFF_NO_PI) == IFF_TUN | IFF_NO_PI
                && libc::if_nametoindex(actual.ifr_name.as_ptr()) == index
        };
        if !matches {
            return Err(Error::Host(HostError::HostTunDescriptorMismatch));
        }
        let current = get_mtu(&self.name)?;
        if current != mtu {
            set_mtu(&self.name, mtu)?;
        }
        let actual = if current == mtu {
            current
        } else {
            get_mtu(&self.name)?
        };
        self.mtu = actual;
        self.segments.retain(|segment| segment.len() <= actual);
        Ok(actual)
    }

    pub fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // A cached segment is deliverable now; waiting for the descriptor would stall a packet that
        // is already in hand.
        if !self.segments.is_empty() {
            return std::task::Poll::Ready(Ok(()));
        }
        match &mut self.file {
            Some(file) => file.poll_read_ready(cx),
            None => std::task::Poll::Ready(Err(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "TUN_DEVICE_CLOSED",
            ))),
        }
    }

    pub fn poll_write_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut self.file {
            Some(file) => file.poll_write_ready(cx),
            None => std::task::Poll::Ready(Err(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "TUN_DEVICE_CLOSED",
            ))),
        }
    }

    pub fn close(&mut self) {
        self.file = None;
        // A closed handle hands out nothing: a segment cached before the close is business data
        // that must not reach a caller once the device is gone.
        self.segments.clear();
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn mtu(&self) -> usize {
        self.mtu
    }

    /// `Ok(None)` means the queue was empty. Segments cut from an earlier super packet are handed
    /// out first, so one read yields at most one frame but possibly several packets that each pass
    /// the caller's own checks and budget. A frame longer than the super-packet bound is refused by
    /// validation instead of being accepted as a truncated packet.
    pub fn read_packet(&mut self) -> Result<Option<Vec<u8>>> {
        if let Some(segment) = self.segments.pop_front() {
            return Ok(Some(segment));
        }
        if !self.vnet {
            let mtu = self.mtu;
            let Some(packet) = self.read_frame()? else {
                return Ok(None);
            };
            validate_packet_at(packet, mtu)?;
            return Ok(Some(packet.to_vec()));
        }
        // At most this many frames are examined per call, so a device that keeps producing frames
        // this module refuses cannot hold the caller in one read indefinitely.
        for _ in 0..MAX_REFUSED_SCAN {
            let mtu = self.mtu;
            let Some(frame) = self.read_frame()? else {
                return Ok(None);
            };
            match decode_frame_at(frame, mtu) {
                Ok(segments) => {
                    self.segments = segments;
                    return Ok(self.segments.pop_front());
                }
                // A frame this module cannot turn into ordinary packets is dropped and counted,
                // never escalated: one refused frame must not end the member, and the device stays
                // readable. Errors from the read itself above are device-level and still end the
                // caller, so the two are kept apart.
                Err(_) => self.rejected = self.rejected.saturating_add(1),
            }
        }
        Ok(None)
    }

    /// Frames refused and dropped by validation since the previous call, so a caller can fold them
    /// into its own drop accounting instead of leaving the refusal silent.
    pub fn take_rejected(&mut self) -> u64 {
        let taken = self.rejected;
        self.rejected = 0;
        taken
    }

    /// Whether this handle consumed a frame since the previous call, including one it refused.
    /// `Ok(None)` alone cannot distinguish "nothing was queued" from "what was queued was
    /// refused", and callers that clear retained state on an empty read need that difference.
    pub fn take_progress(&mut self) -> bool {
        std::mem::take(&mut self.progressed)
    }

    fn frame_buffer(scratch: &mut Vec<u8>, len: usize) -> &mut [u8] {
        if scratch.len() < len {
            scratch.resize(len, 0);
        }
        &mut scratch[..len]
    }

    fn read_frame(&mut self) -> Result<Option<&mut [u8]>> {
        // 比允许的最大帧多读一个字节，以便识别截断。MTU 降低后也只读当前上限。
        let capacity = if self.vnet {
            VNET_HDR + SUPER_MAX
        } else {
            self.mtu
        } + 1;
        let frame = Self::frame_buffer(&mut self.scratch, capacity);
        let file = self
            .file
            .as_mut()
            .ok_or(Error::Host(HostError::TunDeviceClosed))?;
        let len = loop {
            match file.try_io(tokio::io::Interest::READABLE, |mut fd| fd.read(frame)) {
                Ok(0) => return Err(Error::Host(HostError::TunDeviceClosed)),
                Ok(len) => break len,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(None),
                Err(error) => return Err(error.into()),
            }
        };
        self.progressed = true;
        Ok(Some(&mut frame[..len]))
    }

    /// 单包一次写入。普通 VNET 包的头部必须全部清零，不沿用先前读到的卸载标志。
    pub fn write_packet(&mut self, packet: &[u8]) -> Result<()> {
        validate_packet_at(packet, self.mtu)?;
        let frame = if self.vnet {
            let frame = Self::frame_buffer(&mut self.scratch, VNET_HDR + packet.len());
            frame[..VNET_HDR].fill(0);
            frame[VNET_HDR..].copy_from_slice(packet);
            frame
        } else {
            packet
        };
        Self::write_frame(self.file.as_ref(), frame)
    }

    /// 短写不能拆成第二帧重试；队列满时向上层报告 WouldBlock。
    fn write_frame(file: Option<&crate::socket::Io<File>>, frame: &[u8]) -> Result<()> {
        let file = file.ok_or(Error::Host(HostError::TunDeviceClosed))?;
        loop {
            match file.try_io(tokio::io::Interest::WRITABLE, |mut fd| fd.write(frame)) {
                Ok(written) if written == frame.len() => return Ok(()),
                Ok(_) => return Err(Error::Host(HostError::TunShortWrite)),
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            }
        }
    }
}

/// Executes local setup on a new thread in an exact verified sibling-owned netns.
/// The caller must keep its owned keeper alive; this never moves the calling thread.
pub fn in_owned_namespace<T: Send + 'static>(
    pid: u32,
    inode: u64,
    action: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    use std::{fs, os::unix::fs::MetadataExt};
    let uid_map = fs::read_to_string("/proc/self/uid_map")?;
    if uid_map.split_whitespace().collect::<Vec<_>>() == ["0", "0", "4294967295"] {
        return Err(Error::Host(HostError::OwnedUserNamespaceRequired));
    }
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
    // SAFETY: getppid has no arguments or memory safety requirements.
    let parent = unsafe { libc::getppid() }.to_string();
    if !status
        .lines()
        .any(|l| l.split_whitespace().collect::<Vec<_>>() == ["PPid:", &parent])
        || std::fs::read_to_string(format!("/proc/{pid}/uid_map"))? != uid_map
    {
        return Err(Error::Host(HostError::TunNamespaceNotHarnessChild));
    }
    if File::open(format!("/proc/{pid}/ns/user"))?
        .metadata()?
        .ino()
        != File::open("/proc/self/ns/user")?.metadata()?.ino()
    {
        return Err(Error::Host(HostError::TunUserNamespaceMismatch));
    }
    let ns = File::open(format!("/proc/{pid}/ns/net"))?;
    if ns.metadata()?.ino() != inode || inode == File::open("/proc/self/ns/net")?.metadata()?.ino()
    {
        return Err(Error::Host(HostError::TunNamespaceInodeMismatch));
    }
    // The shared executor must inherit the caller's namespace, never the setup thread's.
    let runtime = crate::socket::handle();
    std::thread::spawn(move || {
        // SAFETY: a new thread enters only the verified, caller-owned namespace and then exits.
        if unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let _context = runtime.enter();
        action()
    })
    .join()
    .map_err(|_| Error::Host(HostError::OwnedNamespaceThreadFailed))?
}

/// Entry validation shared by both directions: the same complete IPv4/IPv6 packet rules the
/// overlay itself enforces (`bee_core::session::validate_ip`), so this gate is never looser than
/// the one inside `Session`, plus the device MTU bound. Empty packets, a bad IPv4 IHL or total
/// length, and an IPv6 length that does not match (truncation or jumbogram) are refused here
/// instead of being padded, truncated or panicked on.
#[cfg(test)]
pub fn validate_packet(packet: &[u8]) -> Result<()> {
    validate_packet_at(packet, MTU)
}

fn validate_packet_at(packet: &[u8], mtu: usize) -> Result<()> {
    if packet.len() > mtu {
        return Err(Error::Decode(DecodeError::InvalidValue {
            field: "TUN packet length",
            reason: "exceeds device MTU",
        }));
    }
    bee_core::session::validate_ip(packet)
}

/// Creates a host-owned device without initializing the protocol executor or retaining a copy.
/// `vnet` also gives the device the ten-byte offload header and asks the kernel for checksum and
/// TCP segmentation offload; every step of that negotiation is read back, so a device that cannot
/// honour it is refused here instead of being run with a layout one side does not understand. The
/// header byte order is set explicitly rather than left to the host's legacy default, because the
/// handed-over descriptor is re-checked against that setting and both sides must agree on it.
#[cfg(test)]
pub(crate) fn create_exclusive(name: &str, vnet: bool) -> std::io::Result<File> {
    create_exclusive_with_mtu(name, vnet, MTU)
}

pub fn create_exclusive_with_mtu(name: &str, vnet: bool, mtu: usize) -> std::io::Result<File> {
    create_file(name, true, vnet, mtu)
}

fn create_file(name: &str, exclusive: bool, vnet: bool, mtu: usize) -> std::io::Result<File> {
    check_name(name)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(DEVICE)?;
    // 只在卸载设备上查询能力，普通入口保持原有权限与 ioctl 行为。
    if vnet {
        let mut features: libc::c_uint = 0;
        // SAFETY: 内核向有效的整数指针写入设备支持的标志。
        if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNGETFEATURES, &mut features) } < 0 {
            return Err(offload_error());
        }
        if features & IFF_VNET_HDR as libc::c_uint == 0 {
            return Err(unsupported(std::io::Error::new(
                ErrorKind::Unsupported,
                "TUN_VNET_UNSUPPORTED",
            )));
        }
    }
    let mut request = request(name);
    // SAFETY: the ifreq and owned TUN descriptor stay live; the validated name is NUL-terminated.
    let attached = unsafe {
        request.ifr_ifru.ifru_flags = IFF_TUN
            | IFF_NO_PI
            | if exclusive { IFF_TUN_EXCL } else { 0 }
            | if vnet { IFF_VNET_HDR } else { 0 };
        libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut request)
    };
    if attached < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // A plain device never calls the offload ioctls at all, so its behaviour is exactly the one
    // this module had before the header existed.
    if vnet {
        negotiate(&file, name)?;
    }
    set_mtu(name, mtu)?;
    Ok(file)
}

#[derive(Debug, thiserror::Error)]
#[error(transparent)]
struct UnsupportedOffload(std::io::Error);

fn unsupported(error: std::io::Error) -> std::io::Error {
    std::io::Error::new(ErrorKind::Unsupported, UnsupportedOffload(error))
}

pub fn unsupported_offload(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|cause| cause.is::<UnsupportedOffload>())
}

fn offload_error() -> std::io::Error {
    classify_offload_error(std::io::Error::last_os_error())
}

fn classify_offload_error(error: std::io::Error) -> std::io::Error {
    match error.raw_os_error() {
        Some(libc::EINVAL | libc::ENOTTY | libc::EOPNOTSUPP | libc::ENOSYS) => unsupported(error),
        _ => error,
    }
}

/// 三项设置均在交接前完成；只有明确不支持能力的错误可由自动模式回退。
fn negotiate(file: &File, name: &str) -> std::io::Result<()> {
    let fd = file.as_raw_fd();
    let mut size: libc::c_int = VNET_HDR as libc::c_int;
    // SAFETY: TUNSETVNETHDRSZ reads one integer through the pointer; the descriptor is owned here.
    if unsafe { libc::ioctl(fd, libc::TUNSETVNETHDRSZ, &mut size) } < 0 {
        return Err(offload_error());
    }
    let mut actual_size: libc::c_int = 0;
    // SAFETY: same shape, and TUNGETVNETHDRSZ stores one integer.
    if unsafe { libc::ioctl(fd, libc::TUNGETVNETHDRSZ, &mut actual_size) } < 0 {
        return Err(offload_error());
    }
    if actual_size != VNET_HDR as libc::c_int {
        return Err(refused("TUN_VNET_HEADER_SIZE"));
    }
    // The header fields are little endian on the wire, and `TUNGETVNETLE` reports whether that flag
    // was set rather than which order the device happens to use, so the order is set first and only
    // then read back. A device that does not take the setting is refused, not decoded as if it had.
    let mut little_endian: libc::c_int = 1;
    // SAFETY: TUNSETVNETLE reads one integer through the pointer; the descriptor is owned here.
    if unsafe { libc::ioctl(fd, libc::TUNSETVNETLE, &mut little_endian) } < 0 {
        return Err(offload_error());
    }
    let mut actual_endian: libc::c_int = 0;
    // SAFETY: same shape; TUNGETVNETLE stores one integer through the pointer.
    if unsafe { libc::ioctl(fd, libc::TUNGETVNETLE, &mut actual_endian) } < 0 {
        return Err(offload_error());
    }
    if actual_endian != 1 {
        return Err(refused("TUN_VNET_ENDIAN"));
    }
    // TUNSETOFFLOAD 接收掩码值；成功表示内核接受了全部请求的能力。
    if unsafe { libc::ioctl(fd, libc::TUNSETOFFLOAD, TUN_OFFLOAD as libc::c_ulong) } < 0 {
        return Err(offload_error());
    }
    let mut actual = request(name);
    // SAFETY: TUNGETIFF fills the writable ifreq from the live descriptor.
    if unsafe { libc::ioctl(fd, libc::TUNGETIFF, &mut actual) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: TUNGETIFF initialized the flags; this is the last read of the request.
    if unsafe { actual.ifr_ifru.ifru_flags } & IFF_VNET_HDR == 0 {
        return Err(refused("TUN_VNET_HEADER_MISSING"));
    }
    Ok(())
}

/// Re-reads the offload layout a descriptor really has: `Some(size)` when the device carries a
/// header of that size, `None` when it carries none. A device that reports a header size other
/// than ours, or a byte order we cannot decode, can never be parsed correctly, so it is refused
/// here rather than at the first frame.
fn header_size(file: &File) -> Result<Option<usize>> {
    let fd = file.as_raw_fd();
    let mut actual = request("");
    // SAFETY: the descriptor is owned and live; TUNGETIFF fills the writable ifreq.
    if unsafe { libc::ioctl(fd, libc::TUNGETIFF, &mut actual) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: TUNGETIFF initialized the flags.
    if unsafe { actual.ifr_ifru.ifru_flags } & IFF_VNET_HDR == 0 {
        return Ok(None);
    }
    let mut little_endian: libc::c_int = 0;
    // SAFETY: TUNGETVNETLE stores one integer through the pointer.
    if unsafe { libc::ioctl(fd, libc::TUNGETVNETLE, &mut little_endian) } < 0 {
        return Err(refused("HOST_TUN_VNET_READBACK").into());
    }
    if little_endian != 1 {
        return Err(refused("HOST_TUN_VNET_READBACK").into());
    }
    let mut size: libc::c_int = 0;
    // SAFETY: TUNGETVNETHDRSZ stores one integer through the pointer.
    if unsafe { libc::ioctl(fd, libc::TUNGETVNETHDRSZ, &mut size) } < 0 {
        return Err(refused("HOST_TUN_VNET_READBACK").into());
    }
    Ok(Some(
        usize::try_from(size).map_err(|_| refused("HOST_TUN_VNET_READBACK"))?,
    ))
}

fn check_name(name: &str) -> std::io::Result<()> {
    // Deliberately narrow: this is a constant chosen by the caller, never a peer-supplied string,
    // and the kernel would otherwise accept "." or "..".
    let bytes = name.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= NAME_MAX
        && bytes.iter().all(|byte| {
            byte.is_ascii_alphanumeric() || *byte == b'-' || *byte == b'_' || *byte == b'.'
        })
        && name != "."
        && name != "..";
    if valid {
        Ok(())
    } else {
        Err(std::io::Error::new(ErrorKind::InvalidInput, "BAD_TUN_NAME"))
    }
}

pub fn request(name: &str) -> libc::ifreq {
    // SAFETY: `ifreq` is C plain old data (a name array and a union of integers/pointers); all
    // zero is a valid value, and the name is copied byte-wise below.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, src) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *dst = src as libc::c_char;
    }
    request
}

fn current_netns_inode() -> std::io::Result<u64> {
    use std::os::unix::fs::MetadataExt;
    Ok(File::open("/proc/thread-self/ns/net")?.metadata()?.ino())
}

fn get_mtu(name: &str) -> std::io::Result<usize> {
    // SAFETY: 新建 socket 用于读取设备属性，描述符立即转交给 OwnedFd。
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fd 由上面的 socket 创建，此处取得唯一所有权。
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut request = request(name);
    // SAFETY: request 是有效的 ifreq，接口名已验证且以 NUL 结尾。
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::SIOCGIFMTU as _, &mut request) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: 成功的 SIOCGIFMTU 已初始化 ifru_mtu。
    usize::try_from(unsafe { request.ifr_ifru.ifru_mtu }).map_err(|_| refused("TUN_MTU_INVALID"))
}

fn set_mtu(name: &str, mtu: usize) -> std::io::Result<()> {
    // SAFETY: plain fire-and-forget `socket(2)` call; the descriptor is immediately owned below.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` was just created here and is not owned by anything else.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mtu = libc::c_int::try_from(mtu)
        .map_err(|_| std::io::Error::new(ErrorKind::InvalidInput, "TUN_MTU_INVALID"))?;
    let mut request = request(name);
    // SAFETY: `request` is a live `ifreq` whose name field is NUL-terminated; the MTU write only
    // stores an integer member of its union, and SIOCSIFMTU reads exactly those members. The
    // socket is a valid descriptor used solely as its ioctl handle.
    let applied = unsafe {
        request.ifr_ifru.ifru_mtu = mtu;
        libc::ioctl(
            fd.as_raw_fd(),
            libc::SIOCSIFMTU as _,
            &mut request as *mut libc::ifreq,
        )
    };
    if applied < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Local refusal error for the ioctl negotiation, which reports through `std::io::Result`.
fn refused(code: &'static str) -> std::io::Error {
    std::io::Error::new(ErrorKind::InvalidData, code)
}

/// One parsed `virtio_net_hdr`. Every field is little endian, which the device was required to
/// report at creation, so no byte-order branch exists here.
#[derive(Debug)]
struct Header {
    flags: u8,
    gso_type: u8,
    hdr_len: usize,
    gso_size: usize,
    csum_start: usize,
    csum_offset: usize,
}

impl Header {
    fn decode(bytes: &[u8]) -> Self {
        let word = |at: usize| usize::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]));
        Self {
            flags: bytes[0],
            gso_type: bytes[1],
            hdr_len: word(2),
            gso_size: word(4),
            csum_start: word(6),
            csum_offset: word(8),
        }
    }
}

/// Turns one device frame into the packets to hand out. A plain packet is returned after its
/// checksum is completed; a super packet is cut into one packet per `gso_size` payload slice. Every
/// other header is refused, because a header this module does not complete must never reach the
/// caller as if it were a plain packet.
#[cfg(test)]
fn decode_frame(frame: &mut [u8]) -> Result<VecDeque<Vec<u8>>> {
    decode_frame_at(frame, MTU)
}

fn decode_frame_at(frame: &mut [u8], mtu: usize) -> Result<VecDeque<Vec<u8>>> {
    if frame.len() < VNET_HDR {
        return Err(Error::Decode(DecodeError::InvalidValue {
            field: "virtio network header",
            reason: "truncated",
        }));
    }
    let (header, packet) = frame.split_at_mut(VNET_HDR);
    let header = Header::decode(header);
    if header.flags & !KNOWN_FLAGS != 0 {
        return Err(Error::Decode(DecodeError::UnknownBits {
            field: "virtio network flags",
        }));
    }
    // `DATA_VALID` claims a checksum this module never verified, `RSC` describes coalesced
    // segments and `UDP_TUNNEL` an outer checksum; each would be forwarded as something it is not.
    if header.flags & UNSUPPORTED_FLAGS != 0 {
        return Err(Error::Decode(DecodeError::InvalidValue {
            field: "virtio network flags",
            reason: "unsupported offload flags",
        }));
    }
    let mut segments = VecDeque::new();
    match header.gso_type {
        GSO_NONE => segments.push_back(plain(packet, &header, mtu)?),
        GSO_TCPV4 | GSO_TCPV6 => split(packet, &header, &mut segments, mtu)?,
        // UDP segmentation, ECN marking and a UDP tunnel are all frames this module would have to
        // rebuild by other rules; they are refused instead of being forwarded as TCP or as plain.
        _ => {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "GSO type",
                reason: "unsupported segmentation type",
            }));
        }
    }
    Ok(segments)
}

/// One packet that needs no segmentation. `NEEDS_CSUM` is completed in place; without it the
/// packet is forwarded byte for byte, because nothing in the header asks for a repair.
fn plain(packet: &[u8], header: &Header, mtu: usize) -> Result<Vec<u8>> {
    validate_packet_at(packet, mtu)?;
    let mut packet = packet.to_vec();
    if header.flags & NEEDS_CSUM == 0 {
        return Ok(packet);
    }
    complete(&mut packet, header)?;
    Ok(packet)
}

/// The device's own completion rule: sum from `csum_start` with the stored field included, fold,
/// invert and store at `csum_start + csum_offset`. The stored value is what the sender left there,
/// so no pseudo header is rebuilt and no seed is assumed. The IPv4 header checksum is recomputed as
/// well, because a sender that leaves the transport partial is not trusted about the header either.
fn complete(packet: &mut [u8], header: &Header) -> Result<()> {
    let l4 = ip_header_len(packet)?;
    if header.csum_start != l4 {
        return Err(Error::Decode(DecodeError::InvalidValue {
            field: "checksum start",
            reason: "does not match transport header",
        }));
    }
    let field =
        l4.checked_add(header.csum_offset)
            .ok_or(Error::Decode(DecodeError::InvalidValue {
                field: "checksum offset",
                reason: "outside packet",
            }))?;
    if field + 2 > packet.len() {
        return Err(Error::Decode(DecodeError::InvalidValue {
            field: "checksum offset",
            reason: "outside packet",
        }));
    }
    let sum = !tun_rs::checksum(&packet[l4..], 0);
    packet[field..field + 2].copy_from_slice(&sum.to_be_bytes());
    if packet[0] >> 4 == 4 {
        fix_ipv4(&mut packet[..l4]);
    }
    Ok(())
}

/// Cuts one TCP super packet into MTU-sized segments. Every rule below is refused rather than
/// guessed around: a header whose lengths, offsets or type do not describe exactly this packet
/// would otherwise produce segments with a wrong payload, sequence or checksum.
fn split(
    packet: &mut [u8],
    header: &Header,
    out: &mut VecDeque<Vec<u8>>,
    mtu: usize,
) -> Result<()> {
    if packet.len() > SUPER_MAX {
        return Err(Error::Decode(DecodeError::InvalidValue {
            field: "GSO packet length",
            reason: "exceeds super packet limit",
        }));
    }
    // Truncation, a total length that disagrees with the frame, and an unknown version are refused
    // before any offset below is used.
    bee_core::session::validate_ip(packet)?;
    let version = packet[0] >> 4;
    let expected = if version == 4 { GSO_TCPV4 } else { GSO_TCPV6 };
    if header.gso_type != expected {
        return Err(Error::Decode(DecodeError::InvalidValue {
            field: "GSO type",
            reason: "does not match IP version",
        }));
    }
    let ip = ip_header_len(packet)?;
    // Bare, unfragmented TCP only: an extension header, a fragment or another transport would
    // move every offset below, and the device has no way to say that it meant a different layout.
    let protocol = if version == 4 { packet[9] } else { packet[6] };
    if protocol != TCP_PROTOCOL {
        return Err(Error::Decode(DecodeError::InvalidValue {
            field: "GSO IP protocol",
            reason: "requires unfragmented TCP",
        }));
    }
    if version == 4 && u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0 {
        return Err(Error::Decode(DecodeError::InvalidValue {
            field: "GSO IP protocol",
            reason: "requires unfragmented TCP",
        }));
    }
    let tcp = tcp_header_len(packet, ip)?;
    if header.hdr_len != ip + tcp {
        return Err(Error::Decode(DecodeError::InvalidValue {
            field: "GSO header length",
            reason: "does not match IP and TCP headers",
        }));
    }
    if header.csum_start != ip {
        return Err(Error::Decode(DecodeError::InvalidValue {
            field: "GSO checksum start",
            reason: "does not match TCP header",
        }));
    }
    if header.csum_offset != TCP_CSUM_OFFSET {
        return Err(Error::Decode(DecodeError::InvalidValue {
            field: "GSO checksum offset",
            reason: "does not match TCP checksum",
        }));
    }
    if header.gso_size == 0 {
        return Err(Error::Decode(DecodeError::InvalidValue {
            field: "GSO segment size",
            reason: "zero or below minimum segment size",
        }));
    }
    let payload = &packet[header.hdr_len..];
    // `gso_size` is the sender's segment size, which follows the peer's MSS rather than this link's
    // MTU, so a slice is only as wide as both allow. Cutting at the smaller of the two is what the
    // kernel itself does when egress re-segments below the GSO size: the peer sees smaller segments
    // with a continuous sequence, which is the same connection.
    let room = mtu
        .checked_sub(ip + tcp)
        .filter(|room| *room > 0)
        .ok_or(Error::Decode(DecodeError::InvalidValue {
            field: "GSO segment MTU",
            reason: "does not fit packet headers",
        }))?;
    let slice = header.gso_size.min(room);
    // A sender that segments below the floor is refused instead of multiplying one read into an
    // unbounded number of packets; the bound below is derived from this and `SUPER_MAX`.
    if slice < MIN_SLICE {
        return Err(Error::Decode(DecodeError::InvalidValue {
            field: "GSO segment size",
            reason: "zero or below minimum segment size",
        }));
    }
    // An empty super packet would produce no segment at all, and an unbounded one would multiply
    // the work of a single read.
    let count = payload.len().div_ceil(slice);
    if count == 0 {
        return Err(Error::Decode(DecodeError::InvalidValue {
            field: "GSO payload",
            reason: "empty",
        }));
    }
    if count > MAX_SEGMENTS {
        return Err(Error::Decode(DecodeError::InvalidValue {
            field: "GSO segment count",
            reason: "exceeds segment limit",
        }));
    }
    let mut buffers = vec![vec![0u8; ip + tcp + slice]; count];
    let mut sizes = vec![0usize; count];
    let virtio = tun_rs::VirtioNetHdr {
        flags: header.flags,
        gso_type: header.gso_type,
        hdr_len: header.hdr_len as u16,
        gso_size: slice as u16,
        csum_start: header.csum_start as u16,
        csum_offset: header.csum_offset as u16,
    };
    let written = tun_rs::gso_split(packet, virtio, &mut buffers, &mut sizes, 0, version == 6)?;
    for (mut segment, size) in buffers.into_iter().zip(sizes).take(written) {
        segment.truncate(size);
        validate_packet_at(&segment, mtu)?;
        out.push_back(segment);
    }
    Ok(())
}

/// IPv4 header length from IHL, or the fixed IPv6 header. Extension headers are not walked, so a
/// packet that would need them is refused instead of having its transport header guessed.
fn ip_header_len(packet: &[u8]) -> Result<usize> {
    let length = match packet.first().map(|byte| byte >> 4) {
        Some(4) => usize::from(packet[0] & 15) * 4,
        Some(6) => 40,
        _ => {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "inner IP header",
                reason: "invalid version or length",
            }));
        }
    };
    if length < 20 || length > packet.len() {
        return Err(Error::Decode(DecodeError::InvalidValue {
            field: "inner IP header",
            reason: "invalid version or length",
        }));
    }
    Ok(length)
}

/// TCP header length from the data offset, which must fit inside the packet.
fn tcp_header_len(packet: &[u8], ip: usize) -> Result<usize> {
    if ip + 20 > packet.len() {
        return Err(Error::Decode(DecodeError::InvalidValue {
            field: "GSO TCP header",
            reason: "truncated",
        }));
    }
    let length = usize::from(packet[ip + 12] >> 4) * 4;
    if length < 20 || ip + length > packet.len() {
        return Err(Error::Decode(DecodeError::InvalidValue {
            field: "GSO TCP header",
            reason: "invalid data offset",
        }));
    }
    Ok(length)
}

/// 一次 TUN 写入只能提交一个帧。将相邻、可无损重分段的本机 TCP 数据恢复为一个 GSO 帧。
/// 只接受无选项或仅带标准时间戳的 ACK 数据段，避免合并控制标志或其他有逐包语义的选项。
pub struct TcpRun {
    frame: Vec<u8>,
    ip: usize,
    header: usize,
    mss: usize,
    count: usize,
}

impl TcpRun {
    fn checksum_ok(packet: &[u8], ip: usize) -> bool {
        let seed = pseudo_sum(packet, ip, packet[0] >> 4);
        (ip != 20 || tun_rs::checksum(&packet[..ip], 0) == u16::MAX)
            && tun_rs::checksum(&packet[ip..], u64::from(seed)) == u16::MAX
    }

    pub fn accepts(&self, packet: &[u8]) -> bool {
        let first = &self.frame[VNET_HDR..];
        let ip = self.ip;
        // 只合并等长段；最后一个短段或不同流仍由下一次交付处理。
        if packet.len() != self.header + self.mss
            || first.len() + self.mss > u16::MAX as usize
            || first[ip + 13] != 0x10
        {
            return false;
        }
        let ip_matches = if ip == 20 {
            let id = |p: &[u8]| u16::from_be_bytes([p[4], p[5]]);
            first[..4] == packet[..4]
                && id(first).wrapping_add(self.count as u16) == id(packet)
                && first[6..10] == packet[6..10]
                && first[12..20] == packet[12..20]
        } else {
            first[..ip] == packet[..ip]
        };
        let seq = |p: &[u8]| u32::from_be_bytes(p[ip + 4..ip + 8].try_into().expect("TCP 序号"));
        ip_matches
            && first[ip..ip + 4] == packet[ip..ip + 4]
            && seq(first).wrapping_add((first.len() - self.header) as u32) == seq(packet)
            && first[ip + 8..ip + 13] == packet[ip + 8..ip + 13]
            && matches!(packet[ip + 13], 0x10 | 0x18)
            && first[ip + 14..ip + 16] == packet[ip + 14..ip + 16]
            && first[ip + 18..self.header] == packet[ip + 18..self.header]
            && Self::checksum_ok(packet, ip)
    }

    pub fn append(&mut self, packet: &[u8]) {
        self.frame[VNET_HDR + self.ip + 13] = packet[self.ip + 13];
        self.frame.extend_from_slice(&packet[self.header..]);
        self.count += 1;
    }

    pub fn count(&self) -> usize {
        self.count
    }

    fn finish(mut self) -> Vec<u8> {
        if self.count == 1 {
            return self.frame;
        }
        let (vnet, packet) = self.frame.split_at_mut(VNET_HDR);
        let ip = self.ip;
        let len = packet.len() as u16;
        vnet[0] = NEEDS_CSUM;
        vnet[1] = if ip == 20 { GSO_TCPV4 } else { GSO_TCPV6 };
        for (field, value) in vnet[2..].as_chunks_mut::<2>().0.iter_mut().zip([
            self.header,
            self.mss,
            ip,
            TCP_CSUM_OFFSET,
        ]) {
            field.copy_from_slice(&(value as u16).to_le_bytes());
        }
        if ip == 20 {
            packet[2..4].copy_from_slice(&len.to_be_bytes());
            fix_ipv4(&mut packet[..ip]);
        } else {
            packet[4..6].copy_from_slice(&(len - 40).to_be_bytes());
        }
        // CHECKSUM_PARTIAL 需要未取反的伪头和。每个原始分段的完整校验和已经独立核对。
        let seed = fold(pseudo_sum(packet, ip, packet[0] >> 4));
        packet[ip + TCP_CSUM_OFFSET..ip + TCP_CSUM_OFFSET + 2].copy_from_slice(&seed.to_be_bytes());
        self.frame
    }
}

impl Tun {
    pub fn tcp_run(&self, packet: &[u8]) -> Option<TcpRun> {
        if !self.vnet || packet.len() > self.mtu {
            return None;
        }
        let view = bee_core::packet::PacketView::parse(packet).ok()?;
        view.tun_tcp().ok()?;
        let ip = ip_header_len(packet).ok()?;
        let header = ip + tcp_header_len(packet, ip).ok()?;
        let mss = packet.len() - header;
        if mss < MIN_SLICE
            || packet[ip + 12] & 0x0f != 0
            || packet[ip + 13] != 0x10
            || !matches!(
                &packet[ip + 20..header],
                [] | [1, 1, 8, 10, _, _, _, _, _, _, _, _]
            )
            || !TcpRun::checksum_ok(packet, ip)
        {
            return None;
        }
        let mut frame = Vec::with_capacity(VNET_HDR + packet.len());
        frame.resize(VNET_HDR, 0);
        frame.extend_from_slice(packet);
        Some(TcpRun {
            frame,
            ip,
            header,
            mss,
            count: 1,
        })
    }

    pub fn write_tcp_run(&mut self, run: TcpRun) -> Result<()> {
        Self::write_frame(self.file.as_ref(), &run.finish())
    }
}

/// Big-endian 16-bit one's complement sum with the caller's carry-in added. An odd trailing byte
/// is padded on the right, as in RFC 1071.
fn ones_sum(data: &[u8], initial: u32) -> u32 {
    let mut sum = initial;
    let (pairs, rest) = data.as_chunks::<2>();
    for word in pairs {
        sum += u32::from(u16::from_be_bytes(*word));
    }
    if let [last] = rest {
        sum += u32::from(u16::from_be_bytes([*last, 0]));
    }
    sum
}

/// Folds every carry back into the 16-bit field.
fn fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// Pseudo-header contribution of one segment: both addresses, the zero/protocol word and the
/// transport length. The MTU bound above keeps the length inside `u16`.
fn pseudo_sum(segment: &[u8], ip: usize, version: u8) -> u32 {
    let length = (segment.len() - ip) as u16;
    let addresses = if version == 4 {
        &segment[12..20]
    } else {
        &segment[8..40]
    };
    let sum = ones_sum(addresses, 0);
    let sum = ones_sum(&[0, TCP_PROTOCOL], sum);
    ones_sum(&length.to_be_bytes(), sum)
}

/// Recomputes an IPv4 header checksum over the header itself.
fn fix_ipv4(header: &mut [u8]) {
    header[10..12].fill(0);
    let sum = !tun_rs::checksum(header, 0);
    header[10..12].copy_from_slice(&sum.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4(len: usize, header: usize) -> Vec<u8> {
        let mut packet = vec![0u8; len];
        packet[0] = 0x40 | u8::try_from(header / 4).expect("IPv4 header fits IHL");
        let total = u16::try_from(len).expect("fits total length");
        packet[2..4].copy_from_slice(&total.to_be_bytes());
        packet
    }

    fn ipv6(len: usize) -> Vec<u8> {
        let mut packet = vec![0u8; len.max(40)];
        packet[0] = 0x60;
        let payload = u16::try_from(packet.len() - 40).expect("fits payload length");
        packet[4..6].copy_from_slice(&payload.to_be_bytes());
        packet.truncate(len);
        packet
    }

    /// Reference implementation of RFC 1071, deliberately independent of the code under test so a
    /// matching value is real evidence rather than a restatement.
    fn reference_sum(data: &[u8]) -> u16 {
        let mut sum = 0u64;
        for pair in data.chunks(2) {
            let word = match pair {
                [high, low] => u16::from_be_bytes([*high, *low]),
                [high] => u16::from_be_bytes([*high, 0]),
                _ => 0,
            };
            sum += u64::from(word);
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum as u16
    }

    /// Pseudo header of one segment: both addresses, the zero/protocol word and the transport
    /// length. Byte 9 is the IPv4 protocol field but part of the IPv6 flow label, so the version
    /// decides which byte carries the protocol.
    fn pseudo(segment: &[u8], ip: usize, version: u8) -> Vec<u8> {
        let protocol = if version == 4 { segment[9] } else { segment[6] };
        let addresses = if version == 4 {
            &segment[12..20]
        } else {
            &segment[8..40]
        };
        let mut pseudo = addresses.to_vec();
        pseudo.extend_from_slice(&[0, protocol]);
        pseudo.extend_from_slice(&((segment.len() - ip) as u16).to_be_bytes());
        pseudo
    }

    /// The checksum a correct sender puts on the wire: pseudo header plus the transport header and
    /// payload with the field at `offset` zeroed, folded and inverted. Written independently of the
    /// code under test so an equal value is evidence rather than a restatement.
    fn reference_checksum(segment: &[u8], ip: usize, version: u8, offset: usize) -> u16 {
        let mut prefix = pseudo(segment, ip, version);
        let mut transport = segment[ip..].to_vec();
        transport[offset..offset + 2].fill(0);
        prefix.extend_from_slice(&transport);
        !reference_sum(&prefix)
    }

    fn reference_tcp_checksum(segment: &[u8], ip: usize, version: u8) -> u16 {
        reference_checksum(segment, ip, version, TCP_CSUM_OFFSET)
    }

    /// The folded but not inverted pseudo-header sum, which is what a real sender leaves in a
    /// `NEEDS_CSUM` field before the device completes it.
    fn seed(segment: &[u8], ip: usize, version: u8) -> [u8; 2] {
        reference_sum(&pseudo(segment, ip, version)).to_be_bytes()
    }

    /// `(len, ipv4 id, tot or payload length, seq, tcp flags, tcp checksum)` per segment.
    type SegmentFields = (usize, u16, u16, u32, u8, u16);

    /// The golden inputs the host agent captured from a real device: same header, same payload
    /// generator, same addresses and ports, so the expected segments are the kernel's own output.
    struct Golden {
        v6: bool,
        gso_size: usize,
        payload: usize,
        flags: u8,
        ports: (u16, u16),
        expected: &'static [SegmentFields],
    }

    const SEQ: u32 = 0x1122_3344;
    const ACK: u32 = 0x5566_7788;
    const IP_ID: u16 = 0x4321;
    const OPTIONS: [u8; 12] = [
        0x01, 0x01, 0x08, 0x0a, 0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x00,
    ];

    fn golden_cases() -> &'static [Golden] {
        &[
            Golden {
                v6: false,
                gso_size: 128,
                payload: 300,
                flags: 0x18,
                ports: (40000, 8080),
                expected: &[
                    (180, IP_ID, 180, SEQ, 0x10, 58694),
                    (180, IP_ID + 1, 180, SEQ + 128, 0x10, 58565),
                    (96, IP_ID + 2, 96, SEQ + 256, 0x18, 49537),
                ],
            },
            Golden {
                v6: false,
                gso_size: 128,
                payload: 256,
                flags: 0x11,
                ports: (40002, 8082),
                expected: &[
                    (180, IP_ID, 180, SEQ, 0x10, 58690),
                    (180, IP_ID + 1, 180, SEQ + 128, 0x11, 58560),
                ],
            },
            Golden {
                v6: true,
                gso_size: 128,
                payload: 300,
                flags: 0x18,
                ports: (40004, 8084),
                expected: &[
                    (200, 0, 160, SEQ, 0x10, 2552),
                    (200, 0, 160, SEQ + 128, 0x10, 2423),
                    (116, 0, 76, SEQ + 256, 0x18, 58930),
                ],
            },
            Golden {
                v6: false,
                gso_size: 128,
                payload: 129,
                flags: 0x10,
                ports: (40006, 8086),
                expected: &[
                    (180, IP_ID, 180, SEQ, 0x10, 58682),
                    (53, IP_ID + 1, 53, SEQ + 128, 0x10, 64024),
                ],
            },
        ]
    }

    fn payload_bytes(length: usize) -> Vec<u8> {
        (0..length).map(|i| ((i * 37 + 11) % 256) as u8).collect()
    }

    /// One super packet exactly as the device writes it: 10-byte header, IP header, TCP header with
    /// the timestamp options and the pseudo-header seed in the checksum field, then the payload.
    fn golden_frame(case: &Golden) -> Vec<u8> {
        let (ip, tcp) = if case.v6 { (40, 20) } else { (20, 20) };
        let hdr_len = ip + tcp + OPTIONS.len();
        let total = hdr_len + case.payload;
        let mut packet = vec![0u8; total];
        if case.v6 {
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&((total - 40) as u16).to_be_bytes());
            packet[6] = TCP_PROTOCOL;
            packet[7] = 64;
            packet[8..24]
                .copy_from_slice(&[0xfd, 0x42, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99]);
            packet[24..40].copy_from_slice(&[0xfd, 0x42, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]);
        } else {
            packet[0] = 0x45;
            packet[1] = 0;
            packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            packet[4..6].copy_from_slice(&IP_ID.to_be_bytes());
            packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
            packet[8] = 64;
            packet[9] = TCP_PROTOCOL;
            packet[12..16].copy_from_slice(&[10, 64, 9, 99]);
            packet[16..20].copy_from_slice(&[10, 64, 2, 9]);
            fix_ipv4(&mut packet[..ip]);
        }
        packet[ip..ip + 2].copy_from_slice(&case.ports.0.to_be_bytes());
        packet[ip + 2..ip + 4].copy_from_slice(&case.ports.1.to_be_bytes());
        packet[ip + 4..ip + 8].copy_from_slice(&SEQ.to_be_bytes());
        packet[ip + 8..ip + 12].copy_from_slice(&ACK.to_be_bytes());
        packet[ip + 12] = 0x80;
        packet[ip + 13] = case.flags;
        packet[ip + 14..ip + 16].copy_from_slice(&65535u16.to_be_bytes());
        packet[ip + 20..ip + 20 + OPTIONS.len()].copy_from_slice(&OPTIONS);
        packet[hdr_len..].copy_from_slice(&payload_bytes(case.payload));
        let seed = seed(&packet, ip, if case.v6 { 6 } else { 4 });
        packet[ip + TCP_CSUM_OFFSET..ip + TCP_CSUM_OFFSET + 2].copy_from_slice(&seed);
        let mut frame = vec![0u8; VNET_HDR];
        frame[1] = if case.v6 { GSO_TCPV6 } else { GSO_TCPV4 };
        frame[2..4].copy_from_slice(&(hdr_len as u16).to_le_bytes());
        frame[4..6].copy_from_slice(&(case.gso_size as u16).to_le_bytes());
        frame[6..8].copy_from_slice(&(ip as u16).to_le_bytes());
        frame[8..10].copy_from_slice(&(TCP_CSUM_OFFSET as u16).to_le_bytes());
        frame.extend_from_slice(&packet);
        frame
    }

    /// Feeds one frame through the same path a device read takes.
    fn decode(frame: &[u8]) -> Result<Vec<Vec<u8>>> {
        Ok(decode_frame(&mut frame.to_vec())?.into_iter().collect())
    }

    fn fields(segment: &[u8], ip: usize) -> SegmentFields {
        let version = segment[0] >> 4;
        let identity = if version == 4 {
            u16::from_be_bytes([segment[4], segment[5]])
        } else {
            0
        };
        let length = if version == 4 {
            u16::from_be_bytes([segment[2], segment[3]])
        } else {
            u16::from_be_bytes([segment[4], segment[5]])
        };
        (
            segment.len(),
            identity,
            length,
            u32::from_be_bytes([
                segment[ip + 4],
                segment[ip + 5],
                segment[ip + 6],
                segment[ip + 7],
            ]),
            segment[ip + 13],
            u16::from_be_bytes([
                segment[ip + TCP_CSUM_OFFSET],
                segment[ip + TCP_CSUM_OFFSET + 1],
            ]),
        )
    }

    #[test]
    fn golden_super_packets_segment_exactly_like_the_kernel() {
        for case in golden_cases() {
            let frame = golden_frame(case);
            let segments = decode(&frame).expect("golden frame is valid");
            assert_eq!(segments.len(), case.expected.len());
            let ip = if case.v6 { 40 } else { 20 };
            let hdr_len = ip + 20 + OPTIONS.len();
            for (index, (segment, expected)) in
                segments.iter().zip(case.expected.iter()).enumerate()
            {
                let observed = fields(segment, ip);
                assert_eq!(&observed, expected, "segment {index} of the golden case");
                if case.v6 {
                    assert_eq!(observed.2 as usize, segment.len() - 40);
                } else {
                    // Every header checksum is valid: folding the header alone yields all ones.
                    assert_eq!(reference_sum(&segment[..ip]), 0xffff);
                }
                // Independent oracle: the stored value is the standard RFC checksum.
                assert_eq!(
                    observed.5,
                    reference_tcp_checksum(segment, ip, if case.v6 { 6 } else { 4 }),
                    "segment {index} transport checksum"
                );
                assert!(segment.len() <= MTU);
                let payload = &segment[hdr_len..];
                assert!(payload.len() <= case.gso_size);
            }
            let expected_payload: Vec<u8> = segments
                .iter()
                .flat_map(|segment| segment[hdr_len..].to_vec())
                .collect();
            assert_eq!(expected_payload, payload_bytes(case.payload));
        }
    }

    #[test]
    fn segment_flags_keep_psh_and_fin_on_the_last_segment_only() {
        for case in golden_cases() {
            let segments = decode(&golden_frame(case)).expect("golden frame is valid");
            let ip = if case.v6 { 40 } else { 20 };
            for (index, segment) in segments.iter().enumerate() {
                let flags = segment[ip + 13];
                assert_eq!(flags & 0x10, 0x10, "ACK is on every segment");
                if index + 1 < segments.len() {
                    assert_eq!(flags & (TCP_PSH | TCP_FIN), 0);
                    assert_eq!(flags & TCP_CWR, 0);
                } else {
                    assert_eq!(
                        flags & (TCP_PSH | TCP_FIN),
                        case.flags & (TCP_PSH | TCP_FIN)
                    );
                }
            }
        }
    }

    #[test]
    fn sequence_identity_and_lengths_advance_per_segment() {
        let case = &golden_cases()[0];
        let segments = decode(&golden_frame(case)).expect("golden frame is valid");
        for (index, segment) in segments.iter().enumerate() {
            assert_eq!(
                u32::from_be_bytes([segment[24], segment[25], segment[26], segment[27]]),
                SEQ.wrapping_add((index * case.gso_size) as u32)
            );
            assert_eq!(
                u16::from_be_bytes([segment[4], segment[5]]),
                IP_ID.wrapping_add(index as u16)
            );
            assert_eq!(
                u16::from_be_bytes([segment[2], segment[3]]) as usize,
                segment.len()
            );
        }
        // A super packet over the identity space still wraps instead of panicking.
        let mut wrapped = golden_frame(case);
        wrapped[VNET_HDR + 4..VNET_HDR + 6].copy_from_slice(&u16::MAX.to_be_bytes());
        let segments = decode(&wrapped).expect("wrapped identity is still valid");
        assert_eq!(
            u16::from_be_bytes([segments[0][4], segments[0][5]]),
            u16::MAX
        );
        assert_eq!(u16::from_be_bytes([segments[1][4], segments[1][5]]), 0);
    }

    /// A sender whose segment size exceeds this link's MTU: `gso_size` 1448 with a 52-byte header
    /// leaves only 1228 bytes of payload per segment, so the super packet is cut at the smaller of
    /// the two. This is what the kernel itself does when egress re-segments below the GSO size.
    #[test]
    fn a_gso_size_above_the_link_mtu_is_cut_at_the_mtu() {
        let mut case = Golden {
            v6: false,
            gso_size: 1448,
            payload: 2896,
            flags: 0x18,
            ports: (40000, 8080),
            expected: &[],
        };
        let segments = decode(&golden_frame(&case)).expect("a wide super packet is still handled");
        let slice = MTU - 52;
        let expected_count = case.payload.div_ceil(slice);
        assert_eq!(segments.len(), expected_count);
        assert!(expected_count > 2, "the case must need re-segmentation");
        let mut payload = Vec::new();
        for (index, segment) in segments.iter().enumerate() {
            assert!(segment.len() <= MTU, "segment {index} is inside the MTU");
            // Only the last segment is shorter than a full slice.
            let remainder = match case.payload % slice {
                0 => slice,
                remainder => remainder,
            };
            if index + 1 < segments.len() {
                assert_eq!(segment.len(), 52 + slice);
            } else {
                assert_eq!(segment.len(), 52 + remainder);
            }
            assert_eq!(reference_sum(&segment[..20]), 0xffff);
            assert_eq!(
                u16::from_be_bytes([segment[36], segment[37]]),
                reference_tcp_checksum(segment, 20, 4)
            );
            assert_eq!(
                u32::from_be_bytes([segment[24], segment[25], segment[26], segment[27]]),
                SEQ.wrapping_add((index * slice) as u32)
            );
            if index + 1 < segments.len() {
                assert_eq!(segment[33] & (TCP_PSH | TCP_FIN), 0);
            } else {
                assert_eq!(segment[33] & TCP_PSH, TCP_PSH);
            }
            payload.extend_from_slice(&segment[52..]);
        }
        assert_eq!(payload, payload_bytes(case.payload));
        // The same frame at a segment size the link can carry keeps the sender's own slices, with
        // the payload after the last full slice as the only short segment.
        case.gso_size = 1228;
        let segments = decode(&golden_frame(&case)).expect("exact slices");
        assert_eq!(segments.len(), case.payload.div_ceil(1228));
        let full = segments.len() - 1;
        assert!(
            segments[..full]
                .iter()
                .all(|segment| segment.len() == 52 + 1228)
        );
        assert_eq!(segments[full].len(), 52 + (case.payload - full * 1228));
    }

    #[test]
    fn exact_multiple_and_one_byte_remainder_produce_no_extra_segment() {
        let cases = golden_cases();
        let exact = &cases[1];
        assert_eq!(decode(&golden_frame(exact)).unwrap().len(), 2);
        let remainder = &cases[3];
        let segments = decode(&golden_frame(remainder)).unwrap();
        assert_eq!(segments.len(), 2);
        assert_eq!(segments[1].len(), 53);
        assert_eq!(&segments[1][52..], &payload_bytes(129)[128..]);
    }

    /// A plain packet that only asks for the transport checksum, built the way a real sender does.
    fn needs_csum_packet(v6: bool) -> (Vec<u8>, usize) {
        let ip = if v6 { 40 } else { 20 };
        let mut packet = vec![0u8; ip + 20 + 64];
        let total = u16::try_from(packet.len()).expect("fits total length");
        if v6 {
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&(total - 40).to_be_bytes());
            packet[6] = TCP_PROTOCOL;
            packet[8..24]
                .copy_from_slice(&[0xfd, 0x42, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99]);
            packet[24..40].copy_from_slice(&[0xfd, 0x42, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]);
        } else {
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&total.to_be_bytes());
            packet[8] = 64;
            packet[9] = TCP_PROTOCOL;
            packet[12..16].copy_from_slice(&[10, 64, 9, 99]);
            packet[16..20].copy_from_slice(&[10, 64, 2, 9]);
        }
        packet[ip..ip + 2].copy_from_slice(&40000u16.to_be_bytes());
        packet[ip + 2..ip + 4].copy_from_slice(&8080u16.to_be_bytes());
        packet[ip + 12] = 0x50;
        packet[ip + 13] = 0x18;
        for (index, byte) in packet[ip + 20..].iter_mut().enumerate() {
            *byte = (index % 251) as u8;
        }
        let seed = seed(&packet, ip, if v6 { 6 } else { 4 });
        packet[ip + TCP_CSUM_OFFSET..ip + TCP_CSUM_OFFSET + 2].copy_from_slice(&seed);
        (packet, ip)
    }

    #[test]
    fn plain_packet_completion_matches_the_reference_checksum() {
        for v6 in [false, true] {
            let (packet, ip) = needs_csum_packet(v6);
            let segments = decode(&plain_frame(packet.clone(), ip, TCP_CSUM_OFFSET))
                .expect("plain NEEDS_CSUM frame");
            assert_eq!(segments.len(), 1);
            let segment = &segments[0];
            let field = ip + TCP_CSUM_OFFSET;
            assert_eq!(
                u16::from_be_bytes([segment[field], segment[field + 1]]),
                reference_tcp_checksum(segment, ip, if v6 { 6 } else { 4 })
            );
            if !v6 {
                // The header checksum is repaired too, so the packet is independently valid.
                assert_eq!(reference_sum(&segment[..ip]), 0xffff);
            }
        }
        // A UDP frame keeps the field at offset 6: the rule follows the header, not the transport.
        let mut packet = ipv4(20 + 8 + 16, 20);
        packet[9] = 17;
        packet[10..12].fill(0);
        packet[20..22].copy_from_slice(&1234u16.to_be_bytes());
        packet[22..24].copy_from_slice(&443u16.to_be_bytes());
        packet[24..26].copy_from_slice(&(16u16 + 8).to_be_bytes());
        for (index, byte) in packet[28..].iter_mut().enumerate() {
            *byte = (index as u8).wrapping_mul(7);
        }
        let seed = seed(&packet, 20, 4);
        packet[26..28].copy_from_slice(&seed);
        let segments = decode(&plain_frame(packet, 20, 6)).expect("plain UDP NEEDS_CSUM frame");
        assert_eq!(
            u16::from_be_bytes([segments[0][26], segments[0][27]]),
            reference_checksum(&segments[0], 20, 4, 6)
        );
    }

    /// One plain packet in a frame whose header asks only for the checksum completion.
    fn plain_frame(packet: Vec<u8>, csum_start: usize, csum_offset: usize) -> Vec<u8> {
        let mut frame = vec![0u8; VNET_HDR];
        frame[0] = NEEDS_CSUM;
        set_hdr(&mut frame, 6, csum_start as u16);
        set_hdr(&mut frame, 8, csum_offset as u16);
        frame.extend_from_slice(&packet);
        frame
    }

    #[test]
    fn plain_packet_without_needs_csum_is_forwarded_unchanged() {
        let (packet, _) = needs_csum_packet(false);
        let mut frame = vec![0u8; VNET_HDR];
        frame.extend_from_slice(&packet);
        let segments = decode(&frame).expect("plain frame");
        assert_eq!(segments.len(), 1);
        assert_eq!(segments[0], packet);
    }

    /// Builds a valid golden frame and lets one field be broken, so each refusal below is a single
    /// difference from a frame the device really produces.
    fn broken(case: usize, change: impl FnOnce(&Golden, &mut Vec<u8>)) -> Vec<u8> {
        let case = &golden_cases()[case];
        let mut frame = golden_frame(case);
        change(case, &mut frame);
        frame
    }

    /// Header fields are little endian, so the tests patch them without repeating the offsets.
    fn set_hdr(frame: &mut [u8], at: usize, value: u16) {
        frame[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn unsupported_headers_are_refused_instead_of_forwarded() {
        // flags: DATA_VALID, RSC and UDP_TUNNEL, separately and together.
        for flags in [DATA_VALID, RSC, UDP_TUNNEL, DATA_VALID | RSC] {
            assert!(
                decode(&broken(0, |_, frame| frame[0] = flags)).is_err(),
                "{flags}"
            );
        }
        // gso_type: UDP segmentation, UFO, UDP L4 and the ECN marker.
        for gso in [3u8, 0x20, 5, 0x80, GSO_TCPV4 | 0x80, 2, 0xff] {
            assert!(
                decode(&broken(0, |_, frame| frame[1] = gso)).is_err(),
                "{gso}"
            );
        }
        // gso_size zero would make every segment zero payload.
        assert!(matches!(
            decode(&broken(0, |_, frame| set_hdr(frame, 4, 0))),
            Err(Error::Decode(DecodeError::InvalidValue {
                field: "GSO segment size",
                reason: "zero or below minimum segment size"
            }))
        ));
        // hdr_len that disagrees with the real IP plus TCP header.
        for hdr in [0u16, 20, 40, 51, 53, 60, 300, 1000] {
            assert!(
                decode(&broken(0, |_, frame| set_hdr(frame, 2, hdr))).is_err(),
                "{hdr}"
            );
        }
        // csum_start that is not the transport offset.
        for start in [0u16, 4, 12, 19, 21, 24, 40, 52] {
            assert!(
                decode(&broken(0, |_, frame| set_hdr(frame, 6, start))).is_err(),
                "{start}"
            );
        }
        // csum_offset other than the TCP checksum field.
        for offset in [0u16, 2, 6, 15, 17, 18, 20] {
            assert!(
                decode(&broken(0, |_, frame| set_hdr(frame, 8, offset))).is_err(),
                "{offset}"
            );
        }
        // A v4 super packet declared as v6 and the other way round.
        assert!(matches!(
            decode(&broken(0, |_, frame| frame[1] = GSO_TCPV6)),
            Err(Error::Decode(DecodeError::InvalidValue {
                field: "GSO type",
                reason: "does not match IP version"
            }))
        ));
        assert!(matches!(
            decode(&broken(2, |_, frame| frame[1] = GSO_TCPV4)),
            Err(Error::Decode(DecodeError::InvalidValue {
                field: "GSO type",
                reason: "does not match IP version"
            }))
        ));
        // A non-TCP transport, a fragment and a truncated frame.
        assert!(matches!(
            decode(&broken(0, |_, frame| frame[VNET_HDR + 9] = 17)),
            Err(Error::Decode(DecodeError::InvalidValue {
                field: "GSO IP protocol",
                reason: "requires unfragmented TCP"
            }))
        ));
        assert!(matches!(
            decode(&broken(0, |_, frame| frame[VNET_HDR + 7] = 0x20)),
            Err(Error::Decode(DecodeError::InvalidValue {
                field: "GSO IP protocol",
                reason: "requires unfragmented TCP"
            }))
        ));
        let frame = broken(0, |_, _| {});
        for cut in [0usize, 1, 9, 10, 20, 52] {
            assert!(decode(&frame[..cut]).is_err(), "{cut}");
        }
        // A sender that segments below the floor is refused before it can turn one read into an
        // unbounded number of packets.
        for narrow in [1u16, 2, 64, 127] {
            assert!(matches!(
                decode(&broken(0, |_, frame| set_hdr(frame, 4, narrow))),
                Err(Error::Decode(DecodeError::InvalidValue {
                    field: "GSO segment size",
                    reason: "zero or below minimum segment size"
                }))
            ));
        }
        // A super packet above the size bound.
        let mut oversized = vec![0u8; VNET_HDR + SUPER_MAX + 1];
        oversized[1] = GSO_TCPV4;
        assert!(matches!(
            decode(&oversized),
            Err(Error::Decode(DecodeError::InvalidValue {
                field: "GSO packet length",
                reason: "exceeds super packet limit"
            }))
        ));
        // A flag bit outside the documented vocabulary.
        assert!(matches!(
            decode(&broken(0, |_, frame| frame[0] = 0x10)),
            Err(Error::Decode(DecodeError::UnknownBits {
                field: "virtio network flags"
            }))
        ));
        // A segment size larger than the MTU is not a refusal: it is cut at the link MTU instead.
        let wide = decode(&broken(0, |_, frame| set_hdr(frame, 4, 1280)))
            .expect("a wide segment size is handled by cutting at the MTU");
        assert!(wide.iter().all(|segment| segment.len() <= MTU));
        // A super packet with no payload at all.
        let mut empty = golden_frame(&golden_cases()[0]);
        empty.truncate(VNET_HDR + 52);
        set_hdr(&mut empty, 2, 52);
        empty[VNET_HDR + 2..VNET_HDR + 4].copy_from_slice(&52u16.to_be_bytes());
        assert!(matches!(
            decode(&empty),
            Err(Error::Decode(DecodeError::InvalidValue {
                field: "GSO payload",
                reason: "empty"
            }))
        ));
        // A v4 packet too short to hold a TCP header, and one whose TCP data offset leaves the
        // packet: both would otherwise read header bytes that are not there.
        let mut short = vec![0u8; VNET_HDR];
        short[1] = GSO_TCPV4;
        set_hdr(&mut short, 2, 40);
        set_hdr(&mut short, 4, 8);
        let mut packet = ipv4(30, 20);
        packet[9] = TCP_PROTOCOL;
        short.extend_from_slice(&packet);
        assert!(matches!(
            decode(&short),
            Err(Error::Decode(DecodeError::InvalidValue {
                field: "GSO TCP header",
                reason: "truncated"
            }))
        ));
        let mut wide = vec![0u8; VNET_HDR];
        wide[1] = GSO_TCPV4;
        set_hdr(&mut wide, 2, 80);
        set_hdr(&mut wide, 4, 8);
        let mut packet = ipv4(60, 20);
        packet[9] = TCP_PROTOCOL;
        packet[32] = 0xf0;
        wide.extend_from_slice(&packet);
        assert!(matches!(
            decode(&wide),
            Err(Error::Decode(DecodeError::InvalidValue {
                field: "GSO TCP header",
                reason: "invalid data offset"
            }))
        ));
    }

    /// A refused frame is dropped and counted; the device stays readable afterwards, which is the
    /// difference between "this frame is not understood" and "this device failed".
    #[test]
    fn rejected_frames_are_counted_and_the_device_stays_readable() {
        let (mut tun, wire) = Tun::test_pair_with(true).unwrap();
        assert_eq!(tun.take_rejected(), 0);
        // One frame whose gso_type this module does not implement.
        let mut refused = golden_frame(&golden_cases()[0]);
        refused[1] = 3;
        wire.send(&refused).unwrap();
        assert!(matches!(tun.read_packet(), Ok(None)));
        assert_eq!(tun.take_rejected(), 1);
        // A refusal is not an empty queue: the caller must be able to tell the two apart, because
        // only a read that consumed nothing at all may release its retained state.
        assert!(tun.take_progress(), "a refused frame is still progress");
        // A genuinely empty read reports no progress at all.
        assert!(matches!(tun.read_packet(), Ok(None)));
        assert!(!tun.take_progress());
        // The next frame is still parsed and handed out, so nothing was latched.
        let case = &golden_cases()[0];
        wire.send(&golden_frame(case)).unwrap();
        let mut handed_out = 0;
        while let Ok(Some(packet)) = tun.read_packet() {
            validate_packet(&packet).expect("a handed-out packet is complete");
            handed_out += 1;
        }
        assert_eq!(handed_out, case.expected.len());
        assert_eq!(tun.take_rejected(), 0);
        // A closed handle reports nothing at all, including packets still cached.
        tun.close();
        assert!(matches!(
            tun.read_packet(),
            Err(Error::Host(HostError::TunDeviceClosed))
        ));
    }

    /// The segment floor keeps the bound meaningful: without it a peer-declared 1-byte segment
    /// would let one frame expand into tens of thousands of packets.
    #[test]
    fn a_slice_below_the_floor_is_refused_instead_of_multiplying_the_work() {
        assert_eq!(MAX_SEGMENTS, SUPER_MAX.div_ceil(MIN_SLICE));
        // The bound covers every accepted frame, checked at compile time so a later change to
        // either constant cannot silently narrow it.
        const { assert!(MAX_SEGMENTS * MIN_SLICE >= SUPER_MAX) };
        // Every accepted frame therefore stays inside the bound by construction.
        for gso in [MIN_SLICE as u16, 536, 1228, 1448] {
            let frame = broken(0, |_, frame| set_hdr(frame, 4, gso));
            assert!(decode(&frame).is_ok(), "{gso}");
        }
        for gso in [1u16, MIN_SLICE as u16 - 1] {
            let frame = broken(0, |_, frame| set_hdr(frame, 4, gso));
            assert!(matches!(
                decode(&frame),
                Err(Error::Decode(DecodeError::InvalidValue {
                    field: "GSO segment size",
                    reason: "zero or below minimum segment size"
                }))
            ));
        }
    }

    #[test]
    fn csum_start_offset_boundary_is_refused() {
        // A field that would start past the end of the packet.
        let (packet, ip) = needs_csum_packet(false);
        let mut frame = vec![0u8; VNET_HDR];
        frame[0] = NEEDS_CSUM;
        frame[6..8].copy_from_slice(&(ip as u16).to_le_bytes());
        frame[8..10].copy_from_slice(&(packet.len() as u16).to_le_bytes());
        frame.extend_from_slice(&packet);
        assert!(matches!(
            decode(&frame),
            Err(Error::Decode(DecodeError::InvalidValue {
                field: "checksum offset",
                reason: "outside packet"
            }))
        ));
        // A frame that carries no packet at all.
        let mut empty = vec![0u8; VNET_HDR];
        empty[0] = NEEDS_CSUM;
        assert!(decode(&empty).is_err());
        // A plain packet whose declared start is not its transport offset.
        let (packet, _) = needs_csum_packet(false);
        for start in [0u16, 12, 19, 21, 40] {
            assert!(
                matches!(
                    decode(&plain_frame(
                        packet.clone(),
                        start as usize,
                        TCP_CSUM_OFFSET
                    )),
                    Err(Error::Decode(DecodeError::InvalidValue {
                        field: "checksum start",
                        reason: "does not match transport header"
                    }))
                ),
                "{start}"
            );
        }
    }

    #[test]
    fn a_device_without_the_header_reads_and_writes_bare_packets() {
        let (mut tun, wire) = Tun::test_pair().unwrap();
        let packet = ipv4(20 + 8, 20);
        tun.write_packet(&packet).unwrap();
        let mut received = [0u8; 128];
        let len = wire.recv(&mut received).unwrap();
        assert_eq!(&received[..len], &packet[..]);
        // And a frame written by the peer comes back as the same bare packet.
        wire.send(&packet).unwrap();
        assert_eq!(tun.read_packet().unwrap(), Some(packet.clone()));
        // The MTU bound still applies without the header. A frame inside the read buffer but over
        // the MTU is refused by validation, and so is one that fills the buffer.
        let oversized = ipv4(MTU + 1, 20);
        assert!(matches!(
            tun.write_packet(&oversized),
            Err(Error::Decode(DecodeError::InvalidValue {
                field: "TUN packet length",
                reason: "exceeds device MTU"
            }))
        ));
        wire.send(&ipv4(MTU + 1, 20)).unwrap();
        assert!(matches!(
            tun.read_packet(),
            Err(Error::Decode(DecodeError::InvalidValue {
                field: "TUN packet length",
                reason: "exceeds device MTU"
            }))
        ));
        wire.send(&ipv4(MTU + 2, 20)).unwrap();
        assert!(matches!(
            tun.read_packet(),
            Err(Error::Decode(DecodeError::InvalidValue {
                field: "TUN packet length",
                reason: "exceeds device MTU"
            }))
        ));
        assert!(matches!(tun.read_packet(), Ok(None)));
    }

    #[test]
    fn the_header_is_prepended_exactly_once_and_left_clear() {
        let (mut tun, wire) = Tun::test_pair_with(true).unwrap();
        // 先读入带校验和卸载标志的帧，下一次写入不能继承旧头部或多余的尾部数据。
        let (previous, ip) = needs_csum_packet(false);
        wire.send(&plain_frame(previous, ip, TCP_CSUM_OFFSET))
            .unwrap();
        assert!(tun.read_packet().unwrap().is_some());
        let packet = ipv4(20 + 8, 20);
        tun.write_packet(&packet).unwrap();
        let mut received = [0u8; 128];
        let len = wire.recv(&mut received).unwrap();
        assert_eq!(len, VNET_HDR + packet.len());
        assert_eq!(&received[..VNET_HDR], &[0u8; VNET_HDR]);
        assert_eq!(&received[VNET_HDR..len], &packet[..]);
        // A validated packet is never written twice, so one call is one frame.
        assert!(wire.recv(&mut received).is_err());
    }

    #[test]
    fn continuous_reads_finish_each_frame_before_consuming_the_next() {
        let (mut tun, wire) = Tun::test_pair_with(true).unwrap();
        // Queue different frame sizes back-to-back, with a short plain packet last.
        // Every read must respect the actual datagram length, not the previous frame's.
        let cases = golden_cases();
        for case in cases {
            wire.send(&golden_frame(case)).unwrap();
        }
        let plain = ipv4(20 + 8, 20);
        let mut frame = vec![0u8; VNET_HDR];
        frame.extend_from_slice(&plain);
        wire.send(&frame).unwrap();

        for (frame_index, case) in cases.iter().enumerate() {
            let ip = if case.v6 { 40 } else { 20 };
            for (index, expected) in case.expected.iter().enumerate() {
                let segment = tun.read_packet().unwrap().expect("queued segment");
                assert_eq!(
                    fields(&segment, ip),
                    *expected,
                    "frame {frame_index}, segment {index}"
                );
                assert!(segment.len() <= MTU);
                assert_eq!(
                    tun.take_progress(),
                    index == 0,
                    "frame {frame_index}, segment {index}"
                );
            }
        }
        assert_eq!(tun.read_packet().unwrap(), Some(plain));
        assert!(tun.take_progress());
        assert!(matches!(tun.read_packet(), Ok(None)));
        assert!(!tun.take_progress());
        assert_eq!(tun.take_rejected(), 0);
    }

    #[test]
    fn a_refused_frame_never_leaves_a_segment_behind() {
        let (mut tun, wire) = Tun::test_pair_with(true).unwrap();
        let mut frame = golden_frame(&golden_cases()[0]);
        set_hdr(&mut frame, 8, 6);
        wire.send(&frame).unwrap();
        assert!(matches!(tun.read_packet(), Ok(None)));
        assert!(tun.segments.is_empty(), "a refused frame leaves no segment");
        assert_eq!(tun.take_rejected(), 1);
    }

    #[test]
    fn owned_namespace_action_cannot_run_in_the_host_or_on_an_unverified_inode() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        let called = Arc::new(AtomicBool::new(false));
        let observed = called.clone();
        assert!(
            in_owned_namespace(std::process::id(), 0, move || {
                observed.store(true, Ordering::SeqCst);
                Ok(())
            })
            .is_err()
        );
        assert!(!called.load(Ordering::SeqCst));
    }

    #[test]
    fn mtu_is_the_ipv6_minimum() {
        assert_eq!(MTU, 1280);
    }

    #[test]
    fn interface_names_are_explicit_ascii_and_shorter_than_ifnamsiz() {
        for name in ["mesh0", "m", "tun-1", "a.b_c", "0123456789abcde"] {
            assert!(check_name(name).is_ok(), "{name}");
        }
        for name in [
            "",
            "0123456789abcdef",
            "tun 0",
            "tunnél",
            "tun/0",
            "tun:0",
            ".",
            "..",
            "tun\0x",
        ] {
            let error = check_name(name).expect_err(name);
            assert_eq!(error.kind(), ErrorKind::InvalidInput);
        }
        // Refused before /dev/net/tun is touched, so this holds without CAP_NET_ADMIN.
        assert_eq!(Tun::open("").unwrap_err().kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn rejects_non_tun_descriptors() {
        for errno in [libc::EINVAL, libc::ENOTTY, libc::EOPNOTSUPP, libc::ENOSYS] {
            assert!(unsupported_offload(&classify_offload_error(
                std::io::Error::from_raw_os_error(errno)
            )));
        }
        for errno in [libc::EPERM, libc::EIO, libc::EBUSY] {
            assert!(!unsupported_offload(&classify_offload_error(
                std::io::Error::from_raw_os_error(errno)
            )));
        }
        assert!(!unsupported_offload(&std::io::Error::from(
            ErrorKind::Unsupported
        )));
        let file = File::open("/dev/null").unwrap();
        assert!(Tun::from_file(file, "beehost0", 1, false).is_err());
        let file = File::open("/dev/null").unwrap();
        assert!(Tun::from_file(file, "beehost0", 1, true).is_err());
        assert_eq!(
            create_exclusive("", false).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            create_exclusive("", true).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }

    #[test]
    fn closing_the_host_handle_refuses_further_packets() {
        let mut tun = Tun::test_pair_with(true).unwrap().0;
        // A segment cached from before the close must not survive it: the handle is closed and
        // hands out nothing, not even a packet it already parsed.
        tun.segments.push_back(ipv4(20, 20));
        let mut cx = closed_waker();
        assert!(matches!(
            tun.poll_ready(&mut cx),
            std::task::Poll::Ready(Ok(()))
        ));
        tun.close();
        tun.close();
        assert!(tun.segments.is_empty());
        assert!(matches!(
            tun.read_packet(),
            Err(Error::Host(HostError::TunDeviceClosed))
        ));
        assert!(matches!(
            tun.write_packet(&ipv4(20, 20)),
            Err(Error::Host(HostError::TunDeviceClosed))
        ));
        assert!(matches!(
            tun.poll_ready(&mut cx),
            std::task::Poll::Ready(Err(_))
        ));
    }

    /// A context is only needed to poll readiness, and these tests never depend on being woken.
    fn closed_waker() -> std::task::Context<'static> {
        std::task::Context::from_waker(std::task::Waker::noop())
    }

    #[test]
    fn ipv4_lengths_and_header_length() {
        assert!(validate_packet(&ipv4(20, 20)).is_ok());
        assert!(validate_packet(&ipv4(24, 24)).is_ok());
        assert!(validate_packet(&ipv4(MTU, 20)).is_ok());
        assert!(validate_packet(&ipv4(MTU + 1, 20)).is_err());
        assert!(validate_packet(&ipv4(19, 20)).is_err());
        assert!(validate_packet(&ipv4(20, 16)).is_err());
        assert!(validate_packet(&ipv4(20, 60)).is_err());
        let mut truncated = ipv4(40, 20);
        truncated[2..4].copy_from_slice(&39u16.to_be_bytes());
        assert!(validate_packet(&truncated).is_err());
        assert!(validate_packet(&[]).is_err());
    }

    #[test]
    fn ipv6_lengths_and_jumbograms() {
        assert!(validate_packet(&ipv6(40)).is_ok());
        assert!(validate_packet(&ipv6(60)).is_ok());
        assert!(validate_packet(&ipv6(MTU)).is_ok());
        assert!(validate_packet(&ipv6(MTU + 1)).is_err());
        assert!(validate_packet(&ipv6(39)).is_err());
        let mut truncated = ipv6(60);
        truncated[5] = 21;
        assert!(validate_packet(&truncated).is_err());
        // Payload length zero with trailing bytes: only a jumbogram or a truncation.
        let mut jumbogram = ipv6(60);
        jumbogram[4..6].copy_from_slice(&[0, 0]);
        assert!(validate_packet(&jumbogram).is_err());
    }

    #[test]
    fn unknown_versions_are_rejected() {
        for version in [0u8, 1, 2, 3, 5, 7, 0x0f] {
            let mut packet = ipv4(20, 20);
            packet[0] = (version << 4) | 5;
            assert!(validate_packet(&packet).is_err(), "{version}");
        }
    }

    #[test]
    fn malformed_input_never_panics() {
        let valid = ipv4(MTU, 20);
        for length in 0..=valid.len() {
            let _ = validate_packet(&valid[..length]);
        }
        let mut short = ipv4(20, 20);
        for byte in 0..=u8::MAX {
            short[0] = byte;
            let _ = validate_packet(&short);
            short[3] = byte;
            let _ = validate_packet(&short);
        }
        // The same sweep over the frame parser: every prefix and every header byte.
        let frame = golden_frame(&golden_cases()[2]);
        for length in 0..=frame.len().min(200) {
            let _ = decode(&frame[..length]);
        }
        for byte in 0..=u8::MAX {
            let mut frame = frame.clone();
            frame[0] = byte;
            let _ = decode(&frame);
            frame[1] = byte;
            let _ = decode(&frame);
        }
    }

    /// Real device: needs `CAP_NET_ADMIN` inside an owned netns, so it is never part of the default
    /// run. `BEE_LAB_OWNED_NETNS_OPT_IN` is only an operator opt-in marker, not a proof of
    /// isolation; the harness owns the namespace preflight, link state, addresses and routes. Run
    /// it under an external timeout, because a missing `O_NONBLOCK` would otherwise hang the read.
    /// The data path is deliberately not exercised here: the device is left down and unrouted, so
    /// the harness verifies real traffic after it configures the link.
    #[test]
    #[ignore = "creates a real TUN device; run only inside the owned lab netns"]
    fn real_device_is_created_non_blocking_and_destroyed_on_drop() {
        assert!(
            std::env::var_os("BEE_LAB_OWNED_NETNS_OPT_IN").is_some(),
            "set BEE_LAB_OWNED_NETNS_OPT_IN inside the owned namespace"
        );
        let mut tun = Tun::open("meshlab0").expect("owned netns with CAP_NET_ADMIN");
        assert_eq!(tun.name(), "meshlab0");
        // An empty queue reports "nothing to do" instead of blocking the caller.
        assert!(matches!(tun.read_packet(), Ok(None)));
        // Dropping the only handle removes the device, as no persist flag was ever set.
        drop(tun);
    }

    /// The offload contract against a real device: the header is negotiated, read back and refused
    /// when it is missing, so the parse path cannot be handed a frame of the wrong layout.
    #[test]
    #[ignore = "creates a real TUN device; run only inside the owned lab netns"]
    fn real_offload_device_negotiates_and_hands_over_the_exact_format() {
        assert!(
            std::env::var_os("BEE_LAB_OWNED_NETNS_OPT_IN").is_some(),
            "set BEE_LAB_OWNED_NETNS_OPT_IN inside the owned namespace"
        );
        let file = create_exclusive_with_mtu("meshlab1", true, 1428)
            .expect("owned netns with CAP_NET_ADMIN");
        // The negotiation is observable on the descriptor, so the handover checks have real input.
        assert_eq!(header_size(&file).unwrap(), Some(VNET_HDR));
        let index = {
            let actual = request("meshlab1");
            // SAFETY: the name is NUL-terminated in the request and the call only reads it.
            unsafe { libc::if_nametoindex(actual.ifr_name.as_ptr()) }
        };
        let mut tun = Tun::from_owned_file(file, "meshlab1", index, true)
            .expect("a negotiated device matches its own declaration");
        assert_eq!(tun.mtu(), 1428);
        assert_eq!(get_mtu("meshlab1").unwrap(), 1428);
        let saved = tun.owned_identity;
        tun.owned_identity = Some((index, current_netns_inode().unwrap().wrapping_add(1)));
        assert!(matches!(
            tun.set_owned_mtu(1408),
            Err(Error::Host(HostError::TunNamespaceMismatch))
        ));
        assert_eq!(get_mtu("meshlab1").unwrap(), 1428);
        tun.owned_identity = None;
        assert!(matches!(
            tun.set_owned_mtu(1408),
            Err(Error::Host(HostError::TunNotOwned))
        ));
        assert_eq!(get_mtu("meshlab1").unwrap(), 1428);
        tun.owned_identity = saved;
        assert_eq!(tun.set_owned_mtu(1408).unwrap(), 1408);
        assert_eq!(tun.mtu(), 1408);
        assert_eq!(get_mtu("meshlab1").unwrap(), 1408);
        // The device is created down, so its queue is genuinely empty at this point.
        assert!(matches!(tun.read_packet(), Ok(None)));
        // A write is only accepted once the link is up: the kernel refuses every packet with EIO
        // while the device is down. Bringing it up also makes the kernel emit its own IPv6 router
        // solicitation, so the frames read back below include traffic this module never sent.
        ip(&["link", "set", "meshlab1", "up"]);
        tun.write_packet(&ipv4(20, 20))
            .expect("a zero header is accepted once the link is up");
        let mut frames = 0usize;
        for _ in 0..64 {
            match tun.read_packet() {
                Ok(Some(packet)) => {
                    validate_packet(&packet).expect("a device frame is a complete packet");
                    frames += 1;
                }
                Ok(None) => break,
                Err(error) => panic!("read the device: {error}"),
            }
        }
        assert!(
            frames > 0,
            "the kernel emits its own link-local traffic once the link is up"
        );
        // The same descriptor claimed without the header must be refused.
        let bare = create_exclusive("meshlab2", false).expect("second device");
        assert_eq!(header_size(&bare).unwrap(), None);
        drop(bare);
        drop(tun);
    }

    fn ip(args: &[&str]) {
        let status = std::process::Command::new("ip")
            .args(args)
            .status()
            .expect("run ip");
        assert!(status.success(), "ip {args:?}");
    }

    /// Mirrors one received TCP packet into the opposite direction with a fresh twenty-byte header,
    /// so the test peer never has to know the sender's ephemeral port in advance.
    fn reply_packet(received: &[u8], flags: u8, seq: u32, ack: u32) -> Vec<u8> {
        let mut reply = vec![0u8; 40];
        reply[0] = 0x45;
        reply[2..4].copy_from_slice(&40u16.to_be_bytes());
        reply[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        reply[8] = 64;
        reply[9] = TCP_PROTOCOL;
        reply[12..16].copy_from_slice(&received[16..20]);
        reply[16..20].copy_from_slice(&received[12..16]);
        reply[20..22].copy_from_slice(&received[22..24]);
        reply[22..24].copy_from_slice(&received[20..22]);
        reply[24..28].copy_from_slice(&seq.to_be_bytes());
        reply[28..32].copy_from_slice(&ack.to_be_bytes());
        reply[32] = 0x50;
        reply[33] = flags;
        reply[34..36].copy_from_slice(&65535u16.to_be_bytes());
        let sum = !fold(ones_sum(&reply[20..], pseudo_sum(&reply, 20, 4)));
        reply[36..38].copy_from_slice(&sum.to_be_bytes());
        fix_ipv4(&mut reply[..20]);
        reply
    }

    /// First-stage data-path evidence: a real kernel TCP sender on this device produces a real GSO
    /// super packet, and this module hands its segments out as ordinary packets. Every segment is
    /// inside the MTU, carries a correct IPv4 and TCP checksum, keeps PSH/FIN for the last slice
    /// only, and the reassembled payload is the sender's bytes. Runs only inside an owned netns.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN and a real TCP stack; run only inside the owned lab netns"]
    fn real_kernel_gso_super_packet_is_segmented_into_valid_packets() {
        use std::{net::TcpStream, thread, time::Duration};
        assert!(
            std::env::var_os("BEE_LAB_OWNED_NETNS_OPT_IN").is_some(),
            "set BEE_LAB_OWNED_NETNS_OPT_IN inside the owned namespace"
        );
        let uid_map = std::fs::read_to_string("/proc/self/uid_map").expect("read uid_map");
        assert_ne!(
            uid_map.split_whitespace().collect::<Vec<_>>(),
            ["0", "0", "4294967295"],
            "this test needs an owned user namespace, not the host one"
        );
        let name = "gsotest0";
        let device = create_exclusive(name, true).expect("owned netns with CAP_NET_ADMIN");
        let mut tun = Tun::test_device(device, name, true);
        ip(&["addr", "add", "10.64.1.1/24", "dev", name]);
        ip(&["link", "set", name, "up"]);
        ip(&["route", "add", "10.64.9.9/32", "dev", name]);

        let payload: Vec<u8> = (0..61440).map(|i| (i * 37 + 11) as u8).collect();
        let sending = payload.clone();
        let sender = thread::spawn(move || {
            let mut stream = TcpStream::connect("10.64.9.9:8080").expect("reach the test peer");
            stream.write_all(&sending).expect("write the payload");
            stream
        });

        // Our side of the connection: one SYN-ACK, then one ACK per segment. The device also
        // carries the kernel's own link-local traffic once the link is up, so every frame is
        // validated as a packet first and only TCP is interpreted.
        let ours = 0x1111_0000u32;
        let mut expected: Option<u32> = None;
        let mut received = Vec::new();
        let mut frames = 0usize;
        let mut super_packets = 0usize;
        let mut slices = 0usize;
        for _ in 0..4000 {
            let frame = tun.read_frame().expect("read the device");
            let Some(frame) = frame else {
                if received.len() >= payload.len() {
                    break;
                }
                thread::sleep(Duration::from_millis(1));
                continue;
            };
            let header = Header::decode(&frame[..VNET_HDR]);
            let segments = decode_frame(frame).expect("the device produces handled frames only");
            frames += 1;
            if header.gso_size != 0 {
                super_packets += 1;
                slices += segments.len();
                // A super packet is TCP by construction, so the header below can be read directly.
                for (index, segment) in segments.iter().enumerate() {
                    validate_packet(segment).expect("a slice is a complete packet");
                    let ip = ip_header_len(segment).expect("IPv4 header");
                    assert_eq!(ip, 20);
                    assert_eq!(reference_sum(&segment[..ip]), 0xffff);
                    assert_eq!(
                        u16::from_be_bytes([
                            segment[ip + TCP_CSUM_OFFSET],
                            segment[ip + TCP_CSUM_OFFSET + 1]
                        ]),
                        reference_checksum(segment, ip, 4, TCP_CSUM_OFFSET),
                        "slice {index} transport checksum"
                    );
                    if index + 1 < segments.len() {
                        assert_eq!(segment[ip + 13] & (TCP_PSH | TCP_FIN), 0);
                    }
                }
            }
            for segment in &segments {
                validate_packet(segment).expect("a device frame is a complete packet");
                assert!(segment.len() <= MTU);
                let ip = ip_header_len(segment).expect("IP header");
                let protocol = if segment[0] >> 4 == 4 {
                    segment[9]
                } else {
                    segment[6]
                };
                // Anything but TCP (the kernel's router solicitation, for instance) is only
                // checked as a packet: it is not part of this connection.
                if protocol != TCP_PROTOCOL {
                    continue;
                }
                let tcp = tcp_header_len(segment, ip).expect("TCP header");
                let flags = segment[ip + 13];
                let sequence = u32::from_be_bytes([
                    segment[ip + 4],
                    segment[ip + 5],
                    segment[ip + 6],
                    segment[ip + 7],
                ]);
                let body = &segment[ip + tcp..];
                if flags & 0x04 != 0 {
                    panic!("the test peer must not reset the connection");
                }
                if flags & 0x02 != 0 && flags & 0x10 == 0 {
                    let reply = reply_packet(segment, 0x12, ours, sequence.wrapping_add(1));
                    tun.write_packet(&reply).expect("SYN-ACK");
                    expected = Some(sequence.wrapping_add(1));
                    continue;
                }
                // A segment without payload and without FIN only needs its ACK to be accepted.
                if body.is_empty() && flags & TCP_FIN == 0 {
                    continue;
                }
                if expected.is_none() {
                    expected = Some(sequence);
                }
                if expected == Some(sequence) {
                    received.extend_from_slice(body);
                    let advance = body.len() as u32 + u32::from(flags & TCP_FIN);
                    expected = Some(sequence.wrapping_add(advance));
                }
                let ack = sequence.wrapping_add(body.len() as u32 + u32::from(flags & TCP_FIN));
                let reply = reply_packet(segment, 0x10, ours.wrapping_add(1), ack);
                tun.write_packet(&reply).expect("ACK");
            }
        }
        assert!(
            super_packets > 0,
            "the kernel must produce at least one GSO super packet, saw {super_packets} in \
             {frames} frames with next expected {expected:?}"
        );
        assert!(
            slices >= 2 && slices > super_packets,
            "a super packet must yield more than one slice, saw {slices} in {super_packets}"
        );
        assert!(
            received.len() >= payload.len(),
            "collected {} of {} bytes",
            received.len(),
            payload.len()
        );
        assert_eq!(&received[..payload.len()], &payload[..]);
        drop(sender.join().expect("sender thread"));
        drop(tun);
    }
}
