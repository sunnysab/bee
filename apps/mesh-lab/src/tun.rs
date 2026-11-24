//! Non-blocking Linux TUN handle for the isolated overlay.
//!
//! One real `IFF_TUN | IFF_NO_PI` device with MTU 1280 and no persistence: `TUNSETPERSIST` is
//! never called, so closing the `File` destroys the device. This module never configures
//! addresses, routes, the default route or the link state; the interface is created down and the
//! harness owns everything else. `open` also cannot prove that it runs inside an owned network
//! namespace. Only the harness may call it, after its own owned-netns preflight has passed;
//! nothing here is an isolation check and no public licence is granted. The separate host entry
//! uses `create_exclusive` in its privileged manager and verifies the handed-over descriptor;
//! it never relaxes the owned-namespace entry below.
//!
//! Linux-only (`ifreq` layout and the two ioctcp), registered under `cfg(target_os = "linux")`.
use mesh_core::{Error, Result};
use std::{
    fs::{File, OpenOptions},
    io::{ErrorKind, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::OpenOptionsExt,
    },
};

/// IPv6 minimum link MTU; the device is created with exactly this value.
pub const MTU: usize = 1280;

const DEVICE: &str = "/dev/net/tun";
/// `IFNAMSIZ` is 16 including the NUL, so a usable name is at most 15 bytes.
const NAME_MAX: usize = 15;
/// Linux `uapi/linux/if_tun.h` flags: an L3 device with no 4-byte packet-information prefix.
/// Kept local instead of taking them from `libc`, whose flag constants are not guaranteed on
/// every release; these are values, not layout, so nothing here hand-writes a struct.
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;
const IFF_TUN_EXCL: libc::c_short = 0x8000u16 as libc::c_short;

#[derive(Debug)]
pub struct Tun {
    file: Option<crate::runtime::Io<File>>,
    name: String,
}

impl Tun {
    /// Creates the configured device. Requires `CAP_NET_ADMIN` in the current namespace, i.e. only
    /// inside the owned lab namespace; the name must be a caller-chosen constant, never remote
    /// input, and an empty name (kernel-chosen) is refused.
    pub fn open(name: &str) -> std::io::Result<Self> {
        Ok(Self {
            file: Some(create_file(name, false)?.into()),
            name: name.to_owned(),
        })
    }

    #[cfg(test)]
    pub(crate) fn test_pair() -> std::io::Result<(Self, std::os::unix::net::UnixDatagram)> {
        let (device, peer) = std::os::unix::net::UnixDatagram::pair()?;
        device.set_nonblocking(true)?;
        peer.set_nonblocking(true)?;
        Ok((
            Self {
                file: Some(File::from(OwnedFd::from(device)).into()),
                name: "test-pair".to_owned(),
            },
            peer,
        ))
    }

    /// Opens a nonpersistent TUN in a verified live sibling owned by this harness's parent.
    /// The caller must keep that child alive and configure routes only in its namespace.
    pub fn open_in_owned_namespace(pid: u32, inode: u64, name: &str) -> Result<Self> {
        check_name(name)?;
        let name = name.to_owned();
        in_owned_namespace(pid, inode, move || Ok(Tun::open(&name)?))
    }

    /// Accepts only the exact TUN handed over on the authenticated private host channel.
    pub(crate) fn from_host_file(file: File, name: &str, index: u32) -> Result<Self> {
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
                && std::ffi::CStr::from_ptr(actual.ifr_name.as_ptr()).to_bytes() == name.as_bytes()
                && libc::if_nametoindex(actual.ifr_name.as_ptr()) == index
                && index != 0
                && flags & libc::O_NONBLOCK != 0
                && descriptor_flags & libc::FD_CLOEXEC != 0
        };
        if !matches {
            return Err(Error::Invalid("HOST_TUN_HANDOFF_MISMATCH"));
        }
        Ok(Self {
            file: Some(file.into()),
            name: name.to_owned(),
        })
    }

    pub(crate) fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut self.file {
            Some(file) => file.poll_read_ready(cx),
            None => std::task::Poll::Ready(Err(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "TUN_DEVICE_CLOSED",
            ))),
        }
    }

    pub(crate) fn close(&mut self) {
        self.file = None;
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// `Ok(None)` means the queue was empty. The buffer is one byte above the MTU so an oversized
    /// frame is refused by validation instead of being accepted as a truncated packet.
    pub fn read_packet(&mut self) -> Result<Option<Vec<u8>>> {
        let mut buffer = [0u8; MTU + 1];
        let file = self
            .file
            .as_mut()
            .ok_or(Error::Invalid("TUN_DEVICE_CLOSED"))?;
        let len = loop {
            match file.read(&mut buffer) {
                Ok(0) => return Err(Error::Invalid("TUN_DEVICE_CLOSED")),
                Ok(len) => break len,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(None),
                Err(error) => return Err(error.into()),
            }
        };
        validate_packet(&buffer[..len])?;
        Ok(Some(buffer[..len].to_vec()))
    }

    /// One packet is one write, and only a complete write counts as success: a short write is
    /// reported as an error instead of being retried into a second frame, and a full device queue
    /// surfaces as `WouldBlock` rather than as a silently dropped packet.
    pub fn write_packet(&mut self, packet: &[u8]) -> Result<()> {
        validate_packet(packet)?;
        let file = self
            .file
            .as_mut()
            .ok_or(Error::Invalid("TUN_DEVICE_CLOSED"))?;
        loop {
            match file.write(packet) {
                Ok(written) if written == packet.len() => return Ok(()),
                Ok(_) => return Err(Error::Invalid("TUN_SHORT_WRITE")),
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
        return Err(Error::Invalid("OWNED_USER_NAMESPACE_REQUIRED"));
    }
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
    // SAFETY: getppid has no arguments or memory safety requirements.
    let parent = unsafe { libc::getppid() }.to_string();
    if !status
        .lines()
        .any(|l| l.split_whitespace().collect::<Vec<_>>() == ["PPid:", &parent])
        || std::fs::read_to_string(format!("/proc/{pid}/uid_map"))? != uid_map
    {
        return Err(Error::Invalid("TUN_NAMESPACE_NOT_HARNESS_CHILD"));
    }
    if File::open(format!("/proc/{pid}/ns/user"))?
        .metadata()?
        .ino()
        != File::open("/proc/self/ns/user")?.metadata()?.ino()
    {
        return Err(Error::Invalid("TUN_USER_NAMESPACE_MISMATCH"));
    }
    let ns = File::open(format!("/proc/{pid}/ns/net"))?;
    if ns.metadata()?.ino() != inode || inode == File::open("/proc/self/ns/net")?.metadata()?.ino()
    {
        return Err(Error::Invalid("TUN_NAMESPACE_INODE_MISMATCH"));
    }
    // The shared executor must inherit the caller's namespace, never the setup thread's.
    let runtime = crate::runtime::handle();
    std::thread::spawn(move || {
        // SAFETY: a new thread enters only the verified, caller-owned namespace and then exits.
        if unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let _context = runtime.enter();
        action()
    })
    .join()
    .map_err(|_| Error::Invalid("OWNED_NAMESPACE_THREAD_FAILED"))?
}

/// Entry validation shared by both directions: the same complete IPv4/IPv6 packet rules the
/// overlay itself enforces (`mesh_core::session::validate_ip`), so this gate is never looser than
/// the one inside `Session`, plus the device MTU bound. Empty packets, a bad IPv4 IHL or total
/// length, and an IPv6 length that does not match (truncation or jumbogram) are refused here
/// instead of being padded, truncated or panicked on.
pub fn validate_packet(packet: &[u8]) -> Result<()> {
    if packet.len() > MTU {
        return Err(Error::Invalid("TUN_MTU_EXCEEDED"));
    }
    mesh_core::session::validate_ip(packet)
}

/// Creates a host-owned device without initializing the protocol executor or retaining a copy.
pub(crate) fn create_exclusive(name: &str) -> std::io::Result<File> {
    create_file(name, true)
}

fn create_file(name: &str, exclusive: bool) -> std::io::Result<File> {
    check_name(name)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(DEVICE)?;
    let mut request = request(name);
    // SAFETY: the ifreq and owned TUN descriptor stay live; the validated name is NUL-terminated.
    let attached = unsafe {
        request.ifr_ifru.ifru_flags =
            IFF_TUN | IFF_NO_PI | if exclusive { IFF_TUN_EXCL } else { 0 };
        libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut request)
    };
    if attached < 0 {
        return Err(std::io::Error::last_os_error());
    }
    set_mtu(name)?;
    Ok(file)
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

fn request(name: &str) -> libc::ifreq {
    // SAFETY: `ifreq` is C plain old data (a name array and a union of integers/pointers); all
    // zero is a valid value, and the name is copied byte-wise below.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, src) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *dst = src as libc::c_char;
    }
    request
}

fn set_mtu(name: &str) -> std::io::Result<()> {
    // SAFETY: plain fire-and-forget `socket(2)` call; the descriptor is immediately owned below.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` was just created here and is not owned by anything else.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut request = request(name);
    // SAFETY: `request` is a live `ifreq` whose name field is NUL-terminated; the MTU write only
    // stores an integer member of its union, and SIOCSIFMTU reads exactly those members. The
    // socket is a valid descriptor used solely as its ioctl handle.
    let applied = unsafe {
        request.ifr_ifru.ifru_mtu = MTU as libc::c_int;
        libc::ioctl(
            fd.as_raw_fd(),
            libc::SIOCSIFMTU,
            &mut request as *mut libc::ifreq,
        )
    };
    if applied < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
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
    fn host_handoff_rejects_non_tun_descriptors() {
        let file = File::open("/dev/null").unwrap();
        assert!(Tun::from_host_file(file, "beehost0", 1).is_err());
        assert_eq!(
            create_exclusive("").unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }

    #[test]
    fn closing_the_host_handle_refuses_further_packets() {
        let mut tun = Tun {
            file: Some(File::open("/dev/null").unwrap().into()),
            name: "beehost0".to_owned(),
        };
        tun.close();
        tun.close();
        assert!(matches!(
            tun.read_packet(),
            Err(Error::Invalid("TUN_DEVICE_CLOSED"))
        ));
        assert!(matches!(
            tun.write_packet(&ipv4(20, 20)),
            Err(Error::Invalid("TUN_DEVICE_CLOSED"))
        ));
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
    }

    /// Real device: needs `CAP_NET_ADMIN` inside an owned netns, so it is never part of the default
    /// run. `MESH_LAB_OWNED_NETNS_OPT_IN` is only an operator opt-in marker, not a proof of
    /// isolation; the harness owns the namespace preflight, link state, addresses and routes. Run
    /// it under an external timeout, because a missing `O_NONBLOCK` would otherwise hang the read.
    /// The data path is deliberately not exercised here: the device is left down and unrouted, so
    /// the harness verifies real traffic after it configures the link.
    #[test]
    #[ignore = "creates a real TUN device; run only inside the owned lab netns"]
    fn real_device_is_created_non_blocking_and_destroyed_on_drop() {
        assert!(
            std::env::var_os("MESH_LAB_OWNED_NETNS_OPT_IN").is_some(),
            "set MESH_LAB_OWNED_NETNS_OPT_IN inside the owned namespace"
        );
        let mut tun = Tun::open("meshlab0").expect("owned netns with CAP_NET_ADMIN");
        assert_eq!(tun.name(), "meshlab0");
        // An empty queue reports "nothing to do" instead of blocking the caller.
        assert!(matches!(tun.read_packet(), Ok(None)));
        // Dropping the only handle removes the device, as no persist flag was ever set.
        drop(tun);
    }
}
