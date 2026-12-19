//! Joint SDK/kernel fixture. Test-only; no production path reaches this module.
//!
//! Roles, in creation order:
//! - `coordinator`: run by the outer harness under `unshare --user --map-root-user --net` with the
//!   pre-unshare user/net namespace descriptors. It verifies the anchors, performs the single
//!   namespace-local `lo` up, spawns the other two roles, then erases its own capabilities.
//! - `fixture`: keeps only CAP_NET_RAW in the new userns, receives exactly one SDK socket reference
//!   over SCM_RIGHTS and performs exactly one `SO_BINDTODEVICE` clear on that reference.
//! - `actor`: the real SDK with three Member roles and zero capabilities in all five sets.
//!
//! Every kernel fact is read from `/proc/thread-self`; nothing here synthesizes a topology fact,
//! a syscall observation or a runtime permit.
#![cfg(all(target_os = "linux", feature = "isolated-kernel-fixture"))]

use crate::{Limits, Node, enrollment, permit::HostPermit};
use bee_core::{
    Error, Result,
    identity::{Identity, network_id, node_id},
    membership::{Ticket, TicketClaims},
    native::{
        Endpoint, Group, Host, HostBinding, Interface, Limits as NativeLimits, Listener, Pins,
        Protocol, Source, Spec,
    },
};
use bee_local_config::journal::Journal;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    ffi::{CStr, CString},
    fs,
    mem::size_of,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// One role per reserved isolated loopback port; the middle role carries the injected fault.
const PORTS: [u16; 3] = [47817, 47819, 47821];
const ROLES: [&str; 3] = ["A", "R", "B"];
const HOSTS: [&str; 3] = ["local", "work", "archlinux30"];
const FAMILY_DEADLINE: Duration = Duration::from_secs(30);
const FD_LIMIT: u64 = 64;
const BUSINESS_LIMIT: usize = 1 << 20;
const ANNOUNCEMENT: usize = 48;
const ACK: usize = 16;
/// nsfs `f_type`, checked with `fstatfs` on the descriptor; `st_dev` is not the filesystem type.
const NSFS_MAGIC: libc::c_long = 0x6e73_6673;
/// `/usr/include/linux/nsfs.h`: `NS_GET_USERNS` is `_IO(0xb7, 1)`, so the request carries no size
/// or direction bits.
const NS_GET_USERNS: libc::c_ulong = 0xb701;
const CAP_NET_RAW: u64 = 1 << 13;
const CAP_SETPCAP_INDEX: u64 = 8;
const CAP_SETPCAP: u64 = 1 << CAP_SETPCAP_INDEX;
const CAP_VERSION_3: u32 = 0x2008_0522;

fn invalid(code: &'static str) -> Error {
    Error::Invalid(code)
}
/// A blocked experiment is not a defect in this harness; the caller distinguishes it by the code.
fn blocked(code: &'static str) -> Error {
    Error::Invalid(code)
}
fn is_blocked(error: &Error) -> bool {
    matches!(error, Error::Invalid(code) if code.starts_with("BLOCKED"))
}
fn require(ok: bool, code: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(invalid(code)) }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
/// Only fixed codes and the bare errno leave this process; never format a whole `Error`.
fn describe(error: &Error) -> Value {
    match error {
        Error::Io(io) => json!({ "code": "IO", "errno": io.raw_os_error() }),
        Error::Wire(_) => json!({ "code": "WIRE" }),
        Error::Control(_) => json!({ "code": "CONTROL" }),
        Error::Noise(_) => json!({ "code": "NOISE" }),
        Error::Invalid(code) => json!({ "code": code }),
        Error::Rpc(failure) => json!({ "code": failure.reason() }),
        _ => json!({ "code": "ERROR" }),
    }
}

/// Entry point used by `examples/device-joint.rs`: 0 = passed, 2 = blocked, 1 = failed.
pub fn run(args: &[String]) -> i32 {
    let start = Instant::now();
    let role = args.first().cloned().unwrap_or_default();
    match dispatch(args, start) {
        Ok(()) => 0,
        Err(error) => {
            println!(
                "{}",
                json!({
                    "status": if is_blocked(&error) { "BLOCKED" } else { "FAILED" },
                    "role": role,
                    "pid": std::process::id(),
                    "reason": describe(&error),
                    "monotonic_ms": start.elapsed().as_millis() as u64,
                })
            );
            if is_blocked(&error) { 2 } else { 1 }
        }
    }
}
fn dispatch(args: &[String], start: Instant) -> Result<()> {
    let (role, rest) = args.split_first().ok_or(invalid("ROLE_ARGUMENT"))?;
    match role.as_str() {
        "coordinator" => coordinator(rest, start),
        "actor" => actor(rest, start),
        "fixture" => fixture(rest, start),
        _ => Err(invalid("ROLE_ARGUMENT")),
    }
}

// ---------------------------------------------------------------- clock and arguments

struct Clock {
    start: Instant,
    limit: Duration,
}
impl Clock {
    /// Real clocks only: one wall/monotonic pair per round, shared by every Node.
    fn now(&self) -> Result<(u64, u64)> {
        let elapsed = self.start.elapsed();
        require(elapsed < self.limit, "DEADLINE")?;
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| invalid("CLOCK"))?
            .as_secs();
        Ok((wall, elapsed.as_millis() as u64))
    }
    fn elapsed_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
}
fn number(text: &str) -> Result<u64> {
    require(
        !text.is_empty() && text.len() <= 20 && text.bytes().all(|b| b.is_ascii_digit()),
        "NUMBER_ARGUMENT",
    )?;
    text.parse().map_err(|_| invalid("NUMBER_ARGUMENT"))
}
fn fd_number(text: &str) -> Result<RawFd> {
    let value = number(text)?;
    require((3..=127).contains(&value), "FD_ARGUMENT")?;
    Ok(value as RawFd)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}
impl Family {
    fn parse(text: &str) -> Result<Self> {
        match text {
            "4" => Ok(Self::V4),
            "6" => Ok(Self::V6),
            _ => Err(invalid("FAMILY_ARGUMENT")),
        }
    }
    fn argument(self) -> &'static str {
        match self {
            Self::V4 => "4",
            Self::V6 => "6",
        }
    }
    fn byte(self) -> u8 {
        match self {
            Self::V4 => 4,
            Self::V6 => 6,
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::V4 => "ipv4",
            Self::V6 => "ipv6",
        }
    }
    fn is_v6(self) -> bool {
        self == Self::V6
    }
    fn ip(self) -> IpAddr {
        match self {
            Self::V4 => IpAddr::V4(Ipv4Addr::LOCALHOST),
            Self::V6 => IpAddr::V6(Ipv6Addr::LOCALHOST),
        }
    }
    fn socket(self, port: u16) -> SocketAddr {
        match self {
            Self::V4 => SocketAddr::new(self.ip(), port),
            Self::V6 => SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0)),
        }
    }
    fn prefix(self) -> u8 {
        match self {
            Self::V4 => 32,
            Self::V6 => 128,
        }
    }
}
/// The only real adjacencies: A-R and R-B. A and B are not directly connected.
fn adjacent(a: usize, b: usize) -> bool {
    (a == 0 && b == 1) || (a == 1 && b == 0) || (a == 1 && b == 2) || (a == 2 && b == 1)
}
fn ip_bytes(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(ip) => {
            let mut out = [0; 16];
            out[12..].copy_from_slice(&ip.octets());
            out
        }
        IpAddr::V6(ip) => ip.octets(),
    }
}

// ---------------------------------------------------------------- /proc/thread-self facts

fn read(path: &str, code: &'static str) -> Result<String> {
    fs::read_to_string(path).map_err(|error| fact_error(error, code))
}
/// A permission refusal is never hidden behind a generic fact code: `/proc` entries inside a new
/// user namespace can be `EACCES` for reasons this process cannot fix, and the parent must see the
/// real errno. Everything else keeps its static code so ordinary absence stays recognizable.
fn fact_error(error: std::io::Error, code: &'static str) -> Error {
    match error.raw_os_error() {
        Some(libc::EACCES | libc::EPERM) => Error::Io(error),
        _ => invalid(code),
    }
}
fn open_fact(path: &str, code: &'static str) -> Result<fs::File> {
    fs::File::open(path).map_err(|error| fact_error(error, code))
}
/// Every descriptor this process currently has open, ascending. The `/proc` directory handle that
/// performs the listing is closed before validation, so it cannot appear as a phantom entry.
fn open_fds() -> Result<Vec<RawFd>> {
    let mut fds = Vec::new();
    for entry in fs::read_dir("/proc/thread-self/fd").map_err(|_| invalid("FD_LIST"))? {
        let entry = entry.map_err(|_| invalid("FD_LIST"))?;
        if let Some(fd) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<RawFd>().ok())
        {
            fds.push(fd);
        }
    }
    fds.retain(|fd| descriptor_open(*fd));
    fds.sort_unstable();
    Ok(fds)
}
fn descriptor_open(fd: RawFd) -> bool {
    // SAFETY: F_GETFD reads only the descriptor flag of this number and cannot take ownership.
    (unsafe { libc::fcntl(fd, libc::F_GETFD) }) >= 0
}
fn descriptor_cloexec(fd: RawFd) -> Result<bool> {
    // SAFETY: F_GETFD reads only the descriptor flag of this live descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    require(flags >= 0, "FD_FLAGS")?;
    Ok(flags & libc::FD_CLOEXEC != 0)
}
/// Enforces the child pass list: exactly stdio plus one channel end. Any other descriptor that is
/// still inheritable is sealed here rather than ignored, so the child's table is the declared one;
/// a failing `fcntl` is a real error and is never swallowed.
/// `keep` must be the descriptor number the child is told to use; it alone must stay inheritable.
fn seal_pass_list(keep: RawFd) -> Result<Vec<RawFd>> {
    require((3..=127).contains(&keep), "CHANNEL_FD")?;
    let mut sealed = Vec::new();
    for fd in open_fds()? {
        if fd <= 2 || fd == keep || descriptor_cloexec(fd)? {
            continue;
        }
        set_cloexec(fd, true)?;
        sealed.push(fd);
    }
    for fd in &sealed {
        require(descriptor_cloexec(*fd)?, "FD_LEAK")?;
    }
    require(!descriptor_cloexec(keep)?, "CHANNEL_CLOEXEC")?;
    Ok(sealed)
}
/// Pure pass-list decision: stdio and `channel` are kept, everything else is an unrequested copy.
fn pass_list(open: &[RawFd], channel: RawFd) -> (Vec<RawFd>, Vec<RawFd>) {
    let is_kept = |fd: RawFd| fd <= 2 || fd == channel;
    (
        open.iter().copied().filter(|fd| is_kept(*fd)).collect(),
        open.iter().copied().filter(|fd| !is_kept(*fd)).collect(),
    )
}
/// A child closes every descriptor that is not stdio or its own channel end. They are unrequested
/// copies of the coordinator's table, never a resource this role needs.
fn claim_inherited(channel: RawFd) -> Result<Value> {
    let (kept, closed) = pass_list(&open_fds()?, channel);
    for fd in &closed {
        // SAFETY: this descriptor number belongs to this child and is never used again.
        if unsafe { libc::close(*fd) } != 0 {
            require(
                std::io::Error::last_os_error().raw_os_error() == Some(libc::EBADF),
                "FD_CLOSE",
            )?;
        }
    }
    require(descriptor_open(channel), "CHANNEL_CLOSED")?;
    Ok(json!({
        "kept": kept,
        "closed_unrequested": closed,
        "channel": channel,
        "pass_list": "stdio + own channel end only",
    }))
}
/// Namespace descriptors are nsfs objects: `fstatfs(fd).f_type` is the filesystem type and
/// `fstat(fd).st_ino` is the namespace inode.
fn nsfs_fd(fd: RawFd, code: &'static str) -> Result<u64> {
    let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: filesystem is writable storage; fstatfs does not retain the pointer.
    require(
        unsafe { libc::fstatfs(fd, filesystem.as_mut_ptr()) } == 0,
        code,
    )?;
    // SAFETY: a zero return initialized the structure.
    let filesystem = unsafe { filesystem.assume_init() };
    require(filesystem.f_type == NSFS_MAGIC, code)?;
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: stat is writable storage; fstat does not retain the pointer.
    require(unsafe { libc::fstat(fd, stat.as_mut_ptr()) } == 0, code)?;
    // SAFETY: a zero return initialized the structure.
    let inode = unsafe { stat.assume_init() }.st_ino;
    require(inode != 0, code)?;
    Ok(inode)
}
fn ns_inode(name: &str) -> Result<u64> {
    let (path, code) = match name {
        "user" => ("/proc/thread-self/ns/user", "NS_USER"),
        "net" => ("/proc/thread-self/ns/net", "NS_NET"),
        _ => return Err(invalid("NS_NAME")),
    };
    let file = open_fact(path, code)?;
    nsfs_fd(file.as_raw_fd(), code)
}
/// The kernel resolves the user namespace that owns the current net namespace. The host namespace is
/// never re-read from `/proc/<ppid>`: inside a new user namespace that path is `EACCES` by design, so
/// only the inherited pre-unshare descriptor is authoritative.
fn owner_userns() -> Result<u64> {
    let file = open_fact("/proc/thread-self/ns/net", "OWNER_OPEN")?;
    // SAFETY: the descriptor is a live netns reference; NS_GET_USERNS takes no pointer arguments
    // and returns a newly created descriptor or -1.
    let raw = unsafe { libc::ioctl(file.as_raw_fd(), NS_GET_USERNS) };
    require(raw >= 0, "OWNER_IOCTL")?;
    // SAFETY: a non-negative result is a fresh descriptor owned by this scope.
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };
    nsfs_fd(owned.as_raw_fd(), "OWNER_NSFS")
}
fn current_namespaces(host_userns: u64, host_netns: u64) -> Result<(u64, u64)> {
    let userns = ns_inode("user")?;
    let netns = ns_inode("net")?;
    require(
        host_userns != 0 && host_netns != 0 && userns != host_userns && netns != host_netns,
        "ANCHOR",
    )?;
    Ok((userns, netns))
}
/// Exactly one identity mapping `0 <host_uid> 1`; the initial `0 0 4294967295` map is refused.
fn uid_map() -> Result<u32> {
    let text = read("/proc/thread-self/uid_map", "UIDMAP")?;
    let mut lines = text.lines().filter(|line| !line.trim().is_empty());
    let line = lines.next().ok_or(invalid("UIDMAP"))?;
    let fields: Vec<&str> = line.split_whitespace().collect();
    let host = fields
        .get(1)
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or(invalid("UIDMAP"))?;
    require(
        lines.next().is_none()
            && fields.len() == 3
            && fields[0] == "0"
            && fields[2] == "1"
            && host != 0,
        "UIDMAP",
    )?;
    Ok(host)
}
fn status_mask(text: &str, key: &str) -> Result<u64> {
    let line = text
        .lines()
        .find(|line| line.starts_with(key))
        .ok_or(invalid("CAP_MISSING"))?;
    let value = line[key.len()..].trim();
    require(
        value.len() == 16 && value.bytes().all(|b| b.is_ascii_hexdigit()),
        "CAP_FORMAT",
    )?;
    u64::from_str_radix(value, 16).map_err(|_| invalid("CAP_FORMAT"))
}
/// `[CapInh, CapPrm, CapEff, CapBnd, CapAmb]` as the kernel reports them for this thread.
fn caps() -> Result<[u64; 5]> {
    let text = read("/proc/thread-self/status", "STATUS")?;
    Ok([
        status_mask(&text, "CapInh:")?,
        status_mask(&text, "CapPrm:")?,
        status_mask(&text, "CapEff:")?,
        status_mask(&text, "CapBnd:")?,
        status_mask(&text, "CapAmb:")?,
    ])
}
/// Real readback of NoNewPrivs: the status field and `PR_GET_NO_NEW_PRIVS` must both say 1.
fn nnp() -> Result<u64> {
    let text = read("/proc/thread-self/status", "STATUS")?;
    let line = text
        .lines()
        .find(|line| line.starts_with("NoNewPrivs:"))
        .ok_or(invalid("NNP_MISSING"))?;
    let reported: u64 = line["NoNewPrivs:".len()..]
        .trim()
        .parse()
        .map_err(|_| invalid("NNP_FORMAT"))?;
    // SAFETY: PR_GET_NO_NEW_PRIVS takes integer arguments only and does not mutate state.
    let live = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
    require(live == 1 && reported == 1, "NO_NEW_PRIVS_READBACK")?;
    Ok(1)
}
fn caps_json(caps: [u64; 5]) -> Value {
    json!({
        "inh": format!("{:016x}", caps[0]),
        "prm": format!("{:016x}", caps[1]),
        "eff": format!("{:016x}", caps[2]),
        "bnd": format!("{:016x}", caps[3]),
        "amb": format!("{:016x}", caps[4]),
    })
}

// ---------------------------------------------------------------- capabilities

// Written only: the kernel reads the version and pid through the pointer.
#[allow(dead_code)]
#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}
// Written only: the kernel reads the three capability masks through the pointer.
#[allow(dead_code)]
#[repr(C)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}
fn capset(keep: u64) -> Result<()> {
    let mut header = CapHeader {
        version: CAP_VERSION_3,
        pid: 0,
    };
    let mut data = [
        CapData {
            effective: keep as u32,
            permitted: keep as u32,
            inheritable: 0,
        },
        CapData {
            effective: (keep >> 32) as u32,
            permitted: (keep >> 32) as u32,
            inheritable: 0,
        },
    ];
    // SAFETY: header and data are live and correctly sized for capset(2); no pointer escapes.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_capset,
            std::ptr::from_mut(&mut header),
            data.as_mut_ptr(),
        )
    };
    require(rc == 0, "CAPSET")
}
/// Clears every bounding bit outside `keep`. `PR_CAPBSET_DROP` needs CAP_SETPCAP in the task's own
/// user namespace, which an unprivileged new userns has, but a stricter kernel may ask for the
/// initial one: that is an environment limit (`BLOCKED_BOUNDING_SET`), never a silent pass.
fn drop_bounding(keep: u64) -> Result<()> {
    let bounding = caps()?[3];
    if bounding & !keep == 0 {
        return Ok(());
    }
    for bit in (0..64u64).filter(|bit| *bit != CAP_SETPCAP_INDEX) {
        if keep >> bit & 1 == 1 || bounding >> bit & 1 == 0 {
            continue;
        }
        // SAFETY: PR_CAPBSET_DROP takes integer arguments only.
        if unsafe { libc::prctl(libc::PR_CAPBSET_DROP, bit as libc::c_ulong, 0, 0, 0) } != 0 {
            let errno = std::io::Error::last_os_error().raw_os_error();
            // A bit above CAP_LAST_CAP does not exist.
            if errno != Some(libc::EINVAL) {
                return Err(blocked("BLOCKED_BOUNDING_SET"));
            }
        }
    }
    // The only bit that can still be present is CAP_SETPCAP, and it goes last.
    if keep & CAP_SETPCAP == 0 && caps()?[3] & CAP_SETPCAP != 0 {
        // SAFETY: PR_CAPBSET_DROP takes integer arguments only.
        if unsafe {
            libc::prctl(
                libc::PR_CAPBSET_DROP,
                CAP_SETPCAP_INDEX as libc::c_ulong,
                0,
                0,
                0,
            )
        } != 0
        {
            return Err(blocked("BLOCKED_BOUNDING_SET"));
        }
    }
    Ok(())
}
/// Permanent restriction: bounding set, ambient, then permitted/effective/inheritable, then
/// NoNewPrivs. Everything is read back from `/proc/thread-self` and `prctl`.
fn restrict(keep: u64) -> Result<()> {
    let inherited = caps()?;
    // A capability this role needs but never had is an environment limit, not a code defect.
    if keep & !inherited[1] != 0 {
        return Err(blocked("BLOCKED_CAPABILITY_UNAVAILABLE"));
    }
    drop_bounding(keep)?;
    // SAFETY: clearing the ambient set takes integer arguments only.
    require(
        unsafe {
            libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong,
                0,
                0,
                0,
            )
        } == 0,
        "CAP_AMBIENT",
    )?;
    capset(keep)?;
    // SAFETY: PR_SET_NO_NEW_PRIVS takes integer arguments only.
    require(
        unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } == 0,
        "NO_NEW_PRIVS",
    )?;
    // Effective, permitted, inheritable and ambient are exactly as specified, with NNP = 1.
    let after = caps()?;
    require(
        after[..4] == [0, keep, keep, keep] && after[4] == 0,
        "CAP_READBACK",
    )?;
    require(nnp()? == 1, "NO_NEW_PRIVS_READBACK")?;
    // The bounding set must also be exactly `keep`; a kernel that refused the drop is reported as
    // blocked by `drop_bounding` above, so reaching here means it really is reduced.
    require(after[3] == keep, "CAPBSET_READBACK")
}
/// Prints the capability evidence for one role, then applies `restrict`. A refusal is reported with
/// the observed sets so the parent can quote real numbers instead of a bare error code.
fn restrict_role(role: &'static str, keep: u64) -> Result<()> {
    let before = caps()?;
    let nnp_before = nnp().ok();
    let result = restrict(keep);
    let after = caps()?;
    println!(
        "{}",
        json!({
            "status": if result.is_ok() { "CAPS_REDUCED" } else { "CAPS_REFUSED" },
            "role": role,
            "pid": std::process::id(),
            "keep": format!("{keep:016x}"),
            "caps_before": caps_json(before),
            "caps_after": caps_json(after),
            "nnp_before": nnp_before,
            "nnp_after": nnp().ok(),
            "bounding_exactly_kept": after[3] == keep,
            "reason": result.as_ref().err().map(describe),
        })
    );
    result
}

// ---------------------------------------------------------------- loopback facts

struct Loopback {
    index: u32,
    addresses: Vec<IpAddr>,
    up: bool,
}
fn loopback() -> Result<Loopback> {
    let name = CString::new("lo").expect("static name");
    // SAFETY: name is NUL-terminated and live for the call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    require(index != 0, "LO_INDEX")?;
    let mut head = std::ptr::null_mut();
    // SAFETY: head is writable; the returned list stays owned until freeifaddrs below.
    require(unsafe { libc::getifaddrs(&mut head) } == 0, "LO_ADDRESSES")?;
    struct List(*mut libc::ifaddrs);
    impl Drop for List {
        fn drop(&mut self) {
            // SAFETY: this is the original successful getifaddrs allocation, freed once.
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
    let _list = List(head);
    let mut cursor = head;
    let mut addresses = Vec::new();
    let mut up = false;
    while !cursor.is_null() {
        // SAFETY: every entry belongs to the live list, and the family is checked before casting.
        unsafe {
            let entry = &*cursor;
            require(
                !entry.ifa_name.is_null() && CStr::from_ptr(entry.ifa_name) == name.as_c_str(),
                "ISOLATED_INTERFACE_SET",
            )?;
            if CStr::from_ptr(entry.ifa_name) == name.as_c_str() {
                up |= entry.ifa_flags & libc::IFF_UP as u32 != 0;
                if !entry.ifa_addr.is_null() {
                    match i32::from((*entry.ifa_addr).sa_family) {
                        libc::AF_INET => addresses.push(IpAddr::V4(Ipv4Addr::from(
                            (*entry.ifa_addr.cast::<libc::sockaddr_in>())
                                .sin_addr
                                .s_addr
                                .to_ne_bytes(),
                        ))),
                        libc::AF_INET6 => addresses.push(IpAddr::V6(Ipv6Addr::from(
                            (*entry.ifa_addr.cast::<libc::sockaddr_in6>())
                                .sin6_addr
                                .s6_addr,
                        ))),
                        _ => {}
                    }
                }
            }
            cursor = entry.ifa_next;
        }
    }
    require(
        addresses.iter().all(|ip| {
            *ip == IpAddr::V4(Ipv4Addr::LOCALHOST) || *ip == IpAddr::V6(Ipv6Addr::LOCALHOST)
        }),
        "ISOLATED_LOOPBACK_ADDRESSES",
    )?;
    Ok(Loopback {
        index,
        addresses,
        up,
    })
}

/// The kernel's `struct ifreq` for SIOCGIFFLAGS/SIOCSIFFLAGS: name first, then `ifr_ifru`, whose
/// layout starts with `short ifr_flags` and is 24 bytes long, so the whole struct is 40 bytes.
#[repr(C)]
struct DeviceFlags {
    name: [libc::c_char; libc::IFNAMSIZ],
    flags: libc::c_short,
    /// Padding out to the real `ifr_ifru` size; the kernel may read it, this code never does.
    _pad: [u8; 22],
}
const _: () = assert!(size_of::<DeviceFlags>() == 40);
impl DeviceFlags {
    fn named(name: &str) -> Result<Self> {
        require(!name.is_empty() && name.len() < libc::IFNAMSIZ, "LO_NAME")?;
        let mut out = Self {
            name: [0; libc::IFNAMSIZ],
            flags: 0,
            _pad: [0; 22],
        };
        for (slot, byte) in out.name.iter_mut().zip(name.bytes()) {
            *slot = byte as libc::c_char;
        }
        Ok(out)
    }
}
fn control_socket() -> Result<OwnedFd> {
    // SAFETY: socket has no pointer arguments; a successful descriptor is owned once.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    require(fd >= 0, "LO_SOCKET")?;
    // SAFETY: fd is a newly created, uniquely owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}
fn lo_flags() -> Result<DeviceFlags> {
    let fd = control_socket()?;
    let mut data = DeviceFlags::named("lo")?;
    // SAFETY: SIOCGIFFLAGS reads this live ifreq image and writes only its flags field.
    require(
        unsafe {
            libc::ioctl(
                fd.as_raw_fd(),
                libc::SIOCGIFFLAGS,
                std::ptr::from_mut(&mut data),
            )
        } == 0,
        "LO_GET_FLAGS",
    )?;
    Ok(data)
}
/// The only privileged action of the whole experiment, and only inside the new net namespace.
fn set_lo_up() -> Result<()> {
    let fd = control_socket()?;
    let mut data = lo_flags()?;
    data.flags |= libc::IFF_UP as libc::c_short;
    // SAFETY: SIOCSIFFLAGS reads this live ifreq image; flags sit at the documented offset.
    require(
        unsafe {
            libc::ioctl(
                fd.as_raw_fd(),
                libc::SIOCSIFFLAGS,
                std::ptr::from_mut(&mut data),
            )
        } == 0,
        "LO_SET_FLAGS",
    )?;
    require(
        lo_flags()?.flags & libc::IFF_UP as libc::c_short != 0,
        "LO_UP_READBACK",
    )
}

// ---------------------------------------------------------------- socket facts

/// Only a successful zero-length readback proves an unbound device; errors remain uncertainty.
struct DeviceFact {
    bytes: Vec<u8>,
    errno: Option<i32>,
}
impl DeviceFact {
    fn read(fd: RawFd) -> Self {
        let mut value = [0u8; libc::IFNAMSIZ];
        let mut length = value.len() as libc::socklen_t;
        // SAFETY: value and length describe the whole writable option buffer of this borrowed FD.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                value.as_mut_ptr().cast(),
                &mut length,
            )
        };
        if rc != 0 {
            return Self {
                bytes: Vec::new(),
                errno: std::io::Error::last_os_error().raw_os_error(),
            };
        }
        let length = (length as usize).min(value.len());
        Self {
            bytes: value[..length].to_vec(),
            errno: None,
        }
    }
    /// The declared `lo`, with or without the trailing NUL the kernel reports.
    fn is_lo(&self) -> bool {
        if self.errno.is_some() {
            return false;
        }
        match self.bytes.len() {
            2 => self.bytes == *b"lo",
            3 => self.bytes == *b"lo\0",
            _ => false,
        }
    }
    fn is_absent(&self) -> bool {
        self.errno.is_none() && self.bytes.is_empty()
    }
    fn json(&self) -> Value {
        json!({
            "bytes": self.bytes.len(),
            "errno": self.errno,
            "named_lo": self.is_lo(),
            "absent": self.is_absent(),
        })
    }
}

struct SocketFact {
    fd: RawFd,
    dev: u64,
    inode: u64,
    tuple: SocketAddr,
    v6only: u8,
    nonblock: bool,
    cloexec: bool,
    device: DeviceFact,
}
fn option_i32(fd: RawFd, level: i32, option: i32) -> Result<i32> {
    let mut value: libc::c_int = 0;
    let mut length = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: value and length describe the whole writable option buffer of this borrowed FD.
    require(
        unsafe {
            libc::getsockopt(
                fd,
                level,
                option,
                std::ptr::from_mut(&mut value).cast(),
                &mut length,
            )
        } == 0
            && length as usize == size_of::<libc::c_int>(),
        "SOCKET_OPTION",
    )?;
    Ok(value)
}
fn socket_name(fd: RawFd) -> Result<SocketAddr> {
    // SAFETY: an all-zero sockaddr_storage is valid writable storage for getsockname.
    let mut raw: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut length = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: buffer and length cover the entire storage; no ownership is taken.
    require(
        unsafe { libc::getsockname(fd, std::ptr::from_mut(&mut raw).cast(), &mut length) } == 0
            && length as usize <= size_of::<libc::sockaddr_storage>(),
        "SOCKET_NAME",
    )?;
    match i32::from(raw.ss_family) {
        libc::AF_INET if length as usize == size_of::<libc::sockaddr_in>() => {
            // SAFETY: family and the exact initialized length were checked.
            let address = unsafe { &*std::ptr::from_ref(&raw).cast::<libc::sockaddr_in>() };
            Ok(SocketAddr::new(
                Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()).into(),
                u16::from_be(address.sin_port),
            ))
        }
        libc::AF_INET6 if length as usize == size_of::<libc::sockaddr_in6>() => {
            // SAFETY: family and the exact initialized length were checked.
            let address = unsafe { &*std::ptr::from_ref(&raw).cast::<libc::sockaddr_in6>() };
            Ok(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(address.sin6_addr.s6_addr),
                u16::from_be(address.sin6_port),
                u32::from_be(address.sin6_flowinfo),
                address.sin6_scope_id,
            )))
        }
        _ => Err(invalid("SOCKET_NAME")),
    }
}
fn socket_fact(fd: RawFd) -> Result<SocketFact> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: stat is writable storage; fstat does not retain the pointer.
    require(
        unsafe { libc::fstat(fd, stat.as_mut_ptr()) } == 0,
        "SOCKET_STAT",
    )?;
    // SAFETY: a zero return initialized the structure.
    let stat = unsafe { stat.assume_init() };
    let tuple = socket_name(fd)?;
    require(
        option_i32(fd, libc::SOL_SOCKET, libc::SO_TYPE)? == libc::SOCK_DGRAM
            && option_i32(fd, libc::SOL_SOCKET, libc::SO_DOMAIN)?
                == if tuple.is_ipv6() {
                    libc::AF_INET6
                } else {
                    libc::AF_INET
                },
        "SOCKET_TYPE",
    )?;
    let v6only = if tuple.is_ipv6() {
        u8::from(option_i32(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY)? == 1)
    } else {
        0
    };
    // SAFETY: F_GETFL and F_GETFD take no third argument and do not mutate the descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    // SAFETY: F_GETFD has no pointer or third argument.
    let descriptor = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    require(
        flags >= 0
            && descriptor >= 0
            && flags & libc::O_NONBLOCK != 0
            && descriptor & libc::FD_CLOEXEC != 0,
        "SOCKET_FLAGS",
    )?;
    Ok(SocketFact {
        fd,
        dev: stat.st_dev,
        inode: stat.st_ino,
        tuple,
        v6only,
        nonblock: true,
        cloexec: true,
        device: DeviceFact::read(fd),
    })
}
fn fact_json(fact: &SocketFact) -> Value {
    json!({
        "dev": fact.dev,
        "inode": fact.inode,
        "tuple": fact.tuple.to_string(),
        "family": if fact.tuple.is_ipv6() { "ipv6" } else { "ipv4" },
        "v6only": fact.v6only,
        "nonblock": fact.nonblock,
        "cloexec": fact.cloexec,
        "device_before": fact.device.json(),
    })
}

// ---------------------------------------------------------------- SCM_RIGHTS

/// Fixed announcement so both processes compare the same object identity, not a name.
fn announce(fact: &SocketFact) -> [u8; ANNOUNCEMENT] {
    let mut out = [0u8; ANNOUNCEMENT];
    out[..4].copy_from_slice(b"FDAN");
    out[4] = if fact.tuple.is_ipv6() { 6 } else { 4 };
    out[5] = fact.v6only;
    out[8..16].copy_from_slice(&fact.dev.to_be_bytes());
    out[16..24].copy_from_slice(&fact.inode.to_be_bytes());
    out[24..26].copy_from_slice(&fact.tuple.port().to_be_bytes());
    out[32..48].copy_from_slice(&ip_bytes(fact.tuple.ip()));
    out
}
struct Announced {
    family: u8,
    v6only: u8,
    dev: u64,
    inode: u64,
    port: u16,
    ip: [u8; 16],
}
fn decode_announcement(bytes: &[u8; ANNOUNCEMENT]) -> Result<Announced> {
    require(&bytes[..4] == b"FDAN", "ANNOUNCEMENT_MAGIC")?;
    require(bytes[4] == 4 || bytes[4] == 6, "ANNOUNCEMENT_FAMILY")?;
    let ip: [u8; 16] = bytes[32..48].try_into().expect("fixed offsets");
    let canonical = if bytes[4] == 6 {
        ip_bytes(IpAddr::V6(Ipv6Addr::from(ip)))
    } else {
        ip_bytes(IpAddr::V4(Ipv4Addr::from(
            <[u8; 4]>::try_from(&ip[12..]).expect("fixed slice"),
        )))
    };
    require(canonical == ip, "ANNOUNCEMENT_ADDRESS")?;
    require(bytes[5] <= 1, "ANNOUNCEMENT_V6ONLY")?;
    Ok(Announced {
        family: bytes[4],
        v6only: bytes[5],
        dev: u64::from_be_bytes(bytes[8..16].try_into().expect("fixed offsets")),
        inode: u64::from_be_bytes(bytes[16..24].try_into().expect("fixed offsets")),
        port: u16::from_be_bytes(bytes[24..26].try_into().expect("fixed offsets")),
        ip,
    })
}
/// One `struct cmsghdr` image, aligned exactly as the kernel expects it. The trailing padding to
/// `ALIGN` is part of the header, so the descriptor data starts at `HEADER`.
#[repr(C)]
struct Control {
    len: usize,
    level: libc::c_int,
    kind: libc::c_int,
}
const ALIGN: usize = size_of::<usize>();
const HEADER: usize = size_of::<Control>();
const _: () = assert!(HEADER.is_multiple_of(ALIGN));
fn aligned(value: usize) -> usize {
    (value + ALIGN - 1) & !(ALIGN - 1)
}
/// `CMSG_LEN`: header plus the payload, without the trailing padding.
fn control_len(payload: usize) -> usize {
    HEADER + payload
}
/// `CMSG_SPACE`: header plus the payload rounded up to `ALIGN`.
fn control_space(payload: usize) -> usize {
    HEADER + aligned(payload)
}
fn scm_send(socket: RawFd, fd: RawFd, payload: &[u8]) -> Result<()> {
    // Aligned storage: the control area holds a `Control` and one descriptor.
    let mut space = [0u64; 8];
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr().cast_mut().cast(),
        iov_len: payload.len(),
    };
    // SAFETY: the buffer is large enough for one header and one descriptor, and stays live.
    unsafe {
        let control = space.as_mut_ptr().cast::<Control>();
        std::ptr::write(
            control,
            Control {
                len: control_len(size_of::<RawFd>()),
                level: libc::SOL_SOCKET,
                kind: libc::SCM_RIGHTS,
            },
        );
        std::ptr::write_unaligned(
            space.as_mut_ptr().cast::<u8>().add(HEADER).cast::<RawFd>(),
            fd,
        );
    }
    // SAFETY: an all-zero msghdr is valid storage; every field is set before use.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = std::ptr::from_mut(&mut iov);
    msg.msg_iovlen = 1;
    msg.msg_control = space.as_mut_ptr().cast();
    msg.msg_controllen = control_space(size_of::<RawFd>());
    // SAFETY: iov, control buffer and the descriptor are live for the whole call.
    require(
        unsafe { libc::sendmsg(socket, std::ptr::from_ref(&msg), libc::MSG_NOSIGNAL) }
            == payload.len() as isize,
        "SCM_SEND",
    )
}
/// Accepts exactly one well-formed SCM_RIGHTS descriptor; any other received FD is closed.
/// `MSG_CMSG_CLOEXEC` keeps the received copy close-on-exec, and truncation or a foreign control
/// message is a hard refusal rather than a partial transfer. `Ok(None)` means the sender closed the
/// channel before transferring anything, which is a refused field, not a broken transfer.
fn scm_recv(socket: RawFd, payload: &mut [u8]) -> Result<Option<RawFd>> {
    // Aligned storage for the received control chain, larger than one descriptor needs.
    let mut space = [0u64; 32];
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    // SAFETY: an all-zero msghdr is valid storage; every field is set before use.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = std::ptr::from_mut(&mut iov);
    msg.msg_iovlen = 1;
    msg.msg_control = space.as_mut_ptr().cast();
    msg.msg_controllen = space.len() * size_of::<u64>();
    // SAFETY: iov and control buffer are live for the call; MSG_CMSG_CLOEXEC is the only flag.
    let received =
        unsafe { libc::recvmsg(socket, std::ptr::from_mut(&mut msg), libc::MSG_CMSG_CLOEXEC) };
    if received < 0 {
        return Err(invalid("SCM_RECV"));
    }
    if received == 0 {
        // Ordered EOF: the sender exited without transferring, so nothing was injected.
        return Ok(None);
    }
    let written = msg.msg_controllen.min(space.len() * size_of::<u64>());
    let mut descriptors: Vec<RawFd> = Vec::new();
    let mut malformed = received != payload.len() as isize;
    let mut offset = 0usize;
    while offset + HEADER <= written {
        // SAFETY: the range was bounds-checked against the bytes the kernel reported written.
        let control = unsafe {
            std::ptr::read_unaligned(space.as_ptr().cast::<u8>().add(offset).cast::<Control>())
        };
        if control.len < HEADER || offset + control.len > written {
            malformed = true;
            break;
        }
        if control.level != libc::SOL_SOCKET || control.kind != libc::SCM_RIGHTS {
            malformed = true;
        } else {
            let payload_bytes = control.len - HEADER;
            if !payload_bytes.is_multiple_of(size_of::<RawFd>()) {
                malformed = true;
            } else {
                for index in 0..payload_bytes / size_of::<RawFd>() {
                    // SAFETY: the descriptor bytes live inside the checked control area.
                    descriptors.push(unsafe {
                        std::ptr::read_unaligned(
                            space
                                .as_ptr()
                                .cast::<u8>()
                                .add(offset + HEADER + index * size_of::<RawFd>())
                                .cast::<RawFd>(),
                        )
                    });
                }
            }
        }
        offset += aligned(control.len).max(HEADER);
    }
    malformed |= msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0;
    let accepted = if !malformed && descriptors.len() == 1 {
        descriptors.pop()
    } else {
        None
    };
    for fd in descriptors {
        // SAFETY: these descriptors were received into this process and are never used.
        unsafe { libc::close(fd) };
    }
    match accepted {
        Some(fd) => Ok(Some(fd)),
        None => Err(invalid("SCM_CONTROL")),
    }
}
fn message_send(socket: RawFd, payload: &[u8]) -> Result<()> {
    // SAFETY: payload is readable for its whole length and the descriptor stays borrowed.
    require(
        unsafe {
            libc::send(
                socket,
                payload.as_ptr().cast(),
                payload.len(),
                libc::MSG_NOSIGNAL,
            )
        } == payload.len() as isize,
        "MESSAGE_SEND",
    )
}
fn message_recv(socket: RawFd, payload: &mut [u8]) -> Result<()> {
    // SAFETY: payload is writable for its whole length and the descriptor stays borrowed.
    require(
        unsafe {
            libc::recv(
                socket,
                payload.as_mut_ptr().cast(),
                payload.len(),
                libc::MSG_TRUNC,
            )
        } == payload.len() as isize,
        "MESSAGE_RECV",
    )
}
fn channel() -> Result<(OwnedFd, OwnedFd)> {
    let mut pair: [RawFd; 2] = [0; 2];
    // SAFETY: pair is writable storage for exactly two descriptors; SOCK_CLOEXEC keeps both out of
    // every exec unless a caller clears it for one specific child.
    require(
        unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                pair.as_mut_ptr(),
            )
        } == 0,
        "CHANNEL",
    )?;
    // SAFETY: a successful socketpair created two descriptors owned by this scope.
    Ok(unsafe { (OwnedFd::from_raw_fd(pair[0]), OwnedFd::from_raw_fd(pair[1])) })
}
fn set_cloexec(fd: RawFd, close: bool) -> Result<()> {
    // SAFETY: F_GETFD reads only the descriptor flag of this live FD.
    let current = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    require(current >= 0, "CLOEXEC_GET")?;
    let desired = if close {
        current | libc::FD_CLOEXEC
    } else {
        current & !libc::FD_CLOEXEC
    };
    // SAFETY: F_SETFD writes only the descriptor flag of this live FD.
    require(
        unsafe { libc::fcntl(fd, libc::F_SETFD, desired) } == 0,
        "CLOEXEC_SET",
    )
}
struct AckFact {
    rc: i32,
    errno: i32,
    readback: u16,
}
fn decode_ack(bytes: &[u8; ACK]) -> Result<AckFact> {
    require(&bytes[..4] == b"FDAK", "ACK_MAGIC")?;
    Ok(AckFact {
        rc: i32::from_be_bytes(bytes[4..8].try_into().expect("fixed offsets")),
        errno: i32::from_be_bytes(bytes[8..12].try_into().expect("fixed offsets")),
        readback: u16::from_be_bytes(bytes[12..14].try_into().expect("fixed offsets")),
    })
}

// ---------------------------------------------------------------- declared facts

/// Shared immutable context: one namespace pair, one family, one declared window.
struct Context {
    keys: [[u8; 32]; 3],
    pins: Pins,
    cleanup_id: [u8; 16],
    network: [u8; 6],
    root: [u8; 32],
    family: Family,
    index: u32,
    created_at: u64,
    expires_at: u64,
    host_userns: u64,
    host_netns: u64,
    work: PathBuf,
}
impl Context {
    /// Three role keys on one real `lo`, the family's own addresses and the three reserved ports.
    /// Fresh role facts are bounded by the hash-verified build authorization.
    fn spec(&self, role: usize) -> Spec {
        Spec {
            network_id: self.network,
            local_node_id: node_id(&self.keys[role]),
            pins: Some(self.pins.clone()),
            created_at: Some(self.created_at),
            expires_at: Some(self.expires_at),
            hosts: (0..3)
                .map(|other| HostBinding {
                    host: Host::new(HOSTS[other]).unwrap(),
                    public_key: self.keys[other],
                    group: Group::new("local").unwrap(),
                })
                .collect(),
            interfaces: vec![Interface {
                name: "lo".into(),
                index: self.index,
                addresses: vec![self.family.ip()],
            }],
            allowed_endpoints: (0..3)
                .filter(|other| adjacent(role, *other))
                .map(|other| Endpoint {
                    host: Host::new(HOSTS[other]).unwrap(),
                    protocol: Protocol::Udp,
                    address: self.family.socket(PORTS[other]),
                })
                .collect(),
            listeners: vec![Listener {
                protocol: Protocol::Udp,
                address: self.family.socket(PORTS[role]),
                sources: vec![Source {
                    network: self.family.ip(),
                    prefix: self.family.prefix(),
                }],
            }],
            limits: NativeLimits {
                max_connections: 8,
                max_bytes_per_second: 1_048_576,
                control_objects_per_second: 32,
            },
            cleanup_id: Some(self.cleanup_id),
            public_dht: false,
            discovery_peers: false,
            gateway_mapping: None,
        }
    }
    fn management(&self, role: usize) -> bee_local_config::management_store::Config {
        bee_local_config::management_store::Config {
            state_file: self.work.join(format!("management-{}", ROLES[role])),
            governance_public: self.root,
            epoch: 1,
            realm: [1; 16].try_into().unwrap(),
            initialize: true,
        }
    }
    fn node(
        &self,
        role: usize,
        identity: Identity,
        ticket: Ticket,
        wall: u64,
        now: u64,
    ) -> Result<Node> {
        let subject = self.spec(role);
        let authority = subject.clone();
        let permit =
            HostPermit::isolated_fixture(subject, &authority, self.host_userns, self.host_netns)?;
        let config = enrollment::Config {
            ticket,
            authorities: vec![self.root],
            sequence_file: self.work.join(format!("journal-{}", ROLES[role])),
            management: self.management(role),
        };
        Node::bind_native_member(
            identity,
            config,
            &[self.family.socket(PORTS[role])],
            Limits::default(),
            permit,
            wall,
            now,
        )
    }
}
fn ticket(root: &Identity, identity: &Identity, network: [u8; 6], wall: u64) -> Result<Ticket> {
    Ticket::sign(
        TicketClaims {
            network,
            subject: identity.public(),
            revision: 1,
            not_before: wall,
            expires: wall + 120,
            relay: true,
            data: true,
            revoked: false,
        },
        root,
    )
}
fn packet(family: Family, payload: &[u8]) -> Vec<u8> {
    match family {
        Family::V4 => crate::fixture_packet::ipv4(payload),
        Family::V6 => crate::fixture_packet::ipv6(payload),
    }
}
/// Real polling loop: each round samples one real wall/monotonic pair for every Node.
fn drive(
    nodes: &mut [Node],
    clock: &Clock,
    mut done: impl FnMut(&[Node], u64) -> bool,
) -> Result<u64> {
    loop {
        let (wall, now) = match clock.now() {
            Ok(now) => now,
            Err(error) => {
                println!(
                    "{}",
                    json!({"status":"ACTOR_DEADLINE_STATE", "role":"actor",
                    "pid":std::process::id(), "nodes":nodes.iter().map(|node| json!({
                        "node":hex(&node.id()), "resources":resources_json(&node.resources()),
                        "drop_reasons":node.stats.drop_reasons, "control_errors":node.stats.control_errors,
                        "udp_sent":node.stats.udp_sent_frames,
                        "neighbors":node.session_engine.hop_preferred.keys().map(|id| hex(id)).collect::<Vec<_>>(),
                        "session_peers":node.session_engine.preferred.keys().map(|id| hex(id)).collect::<Vec<_>>(),
                        "routes":node.path_runtime.routes.iter().map(|(dst,next)| json!([hex(dst),hex(next)])).collect::<Vec<_>>(),
                        "handshakes":node.session_engine.handshakes.values().map(|h| json!({"peer":hex(&h.peer),
                            "neighbor_mode":h.mode==bee_core::session::Mode::NeighborAuth,
                            "initiator":h.initiator,"expires":h.expires})).collect::<Vec<_>>(),
                    })).collect::<Vec<_>>() })
                );
                return Err(error);
            }
        };
        for node in nodes.iter_mut() {
            node.poll(wall, now)?;
        }
        if done(nodes, now) {
            return Ok(now);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}
fn resources_json(resources: &crate::Resources) -> Value {
    json!({
        "neighbors": resources.neighbors,
        "handshakes": resources.handshakes,
        "sessions": resources.sessions,
        "hop_epochs": resources.hop_epochs,
        "paths": resources.paths,
        "labels": resources.labels,
        "pending": resources.pending,
        "responses": resources.responses,
        "inbox": resources.inbox,
        "routes": resources.routes,
        "candidates": resources.candidates,
        "challenges": resources.challenges,
        "autonomy": resources.autonomy.is_some(),
        "tcp_connections": resources.tcp_connections,
        "retained_packet_bytes": resources.retained_packet_bytes,
        "paths_include_tombstones": true,
    })
}

// ---------------------------------------------------------------- coordinator

fn coordinator(args: &[String], start: Instant) -> Result<()> {
    require(args.len() == 4, "COORDINATOR_ARGUMENTS")?;
    crate::permit::fixture_build_authority()?;
    let host_userns_fd = fd_number(&args[0])?;
    let host_netns_fd = fd_number(&args[1])?;
    let work = PathBuf::from(&args[2]);
    let family = Family::parse(&args[3])?;
    require(
        work.is_absolute()
            && !work
                .components()
                .any(|part| matches!(part, std::path::Component::ParentDir)),
        "WORK_DIR",
    )?;
    let clock = Clock {
        start,
        limit: FAMILY_DEADLINE,
    };
    // Borrowed anchors: the outer harness opened them before unshare; they stay open, unowned.
    let host_userns = nsfs_fd(host_userns_fd, "ANCHOR_USERNS")?;
    let host_netns = nsfs_fd(host_netns_fd, "ANCHOR_NETNS")?;
    // SAFETY: NS_GET_NSTYPE only reads the type of the two live namespace descriptors.
    require(
        unsafe { libc::ioctl(host_userns_fd, 0xb703) } == libc::CLONE_NEWUSER
            && unsafe { libc::ioctl(host_netns_fd, 0xb703) } == libc::CLONE_NEWNET,
        "ANCHOR_TYPE",
    )?;
    let (userns, netns) = current_namespaces(host_userns, host_netns)?;
    let owner = owner_userns()?;
    require(owner == userns, "OWNER_MISMATCH")?;
    let host_uid = uid_map()?;
    let inherited = caps()?;
    // The single namespace-local privileged action, then the readback that proves it.
    let before = loopback()?;
    if !before.up {
        set_lo_up()?;
    }
    let lo = loopback()?;
    require(lo.up, "LO_DOWN")?;
    if !lo.addresses.contains(&family.ip()) {
        // IPv6 may be disabled on this host; that family stays blocked, never downgraded.
        return Err(blocked("BLOCKED_IPV6_UNAVAILABLE"));
    }

    fs::create_dir(&work).map_err(|_| invalid("WORK_DIR"))?;
    let mut work_guard = WorkDirectory(Some(work.clone()));
    fs::set_permissions(&work, fs::Permissions::from_mode(0o700))
        .map_err(|_| invalid("WORK_DIR"))?;
    let limit = libc::rlimit {
        rlim_cur: FD_LIMIT,
        rlim_max: FD_LIMIT,
    };
    // SAFETY: limit is a live rlimit structure; children inherit the same bound.
    require(
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, std::ptr::from_ref(&limit)) } == 0,
        "FD_LIMIT",
    )?;

    let exe = std::env::current_exe().map_err(|_| invalid("EXE"))?;
    let (actor_end, fixture_end) = channel()?;
    // Children receive the *host* anchors (the pre-unshare inodes), never their own namespace, so
    // `HostPermit::isolated_fixture` can require "current != anchor" on every check.
    let child_args = |role: &str, descriptor: RawFd| {
        vec![
            role.to_string(),
            work.to_string_lossy().into_owned(),
            family.argument().to_string(),
            host_userns.to_string(),
            host_netns.to_string(),
            descriptor.to_string(),
        ]
    };
    // Each child inherits only stdio and its own channel end; `check_pass_list` and `inherited_table`
    // prove that here, before each `exec`, instead of inspecting the child afterwards. The anchor
    // descriptors are already CLOEXEC, so neither child can see the host namespaces.
    set_cloexec(fixture_end.as_raw_fd(), false)?;
    let fixture_sealed = seal_pass_list(fixture_end.as_raw_fd())?;
    let fixture_pass = inherited_table(&[fixture_end.as_raw_fd()], &fixture_sealed)?;
    let mut children = Children(Vec::with_capacity(2));
    children.0.push(spawn(
        &exe,
        &child_args("fixture", fixture_end.as_raw_fd()),
    )?);
    set_cloexec(fixture_end.as_raw_fd(), true)?;
    set_cloexec(actor_end.as_raw_fd(), false)?;
    let actor_sealed = seal_pass_list(actor_end.as_raw_fd())?;
    let actor_pass = inherited_table(&[actor_end.as_raw_fd()], &actor_sealed)?;
    children
        .0
        .push(spawn(&exe, &child_args("actor", actor_end.as_raw_fd()))?);
    set_cloexec(actor_end.as_raw_fd(), true)?;
    let fds = json!({ "fixture": fixture_pass, "actor": actor_pass });
    drop(actor_end);
    drop(fixture_end);
    // Children already hold what they need, so the coordinator gives up everything now — but it must
    // reap them even if that refusal happens, or a stray process would outlive the experiment.
    let dropped = restrict_role("coordinator", 0);
    let codes = reap(&mut children.0, start + FAMILY_DEADLINE);
    drop(children);
    dropped?;
    let codes = codes?;
    let anchors_kept = nsfs_fd(host_userns_fd, "ANCHOR_USERNS")? == host_userns
        && nsfs_fd(host_netns_fd, "ANCHOR_NETNS")? == host_netns;
    let (now_userns, now_netns) = current_namespaces(host_userns, host_netns)?;
    let namespace_unchanged = now_userns == userns && now_netns == netns;
    work_guard.remove()?;
    // BLOCKED is never PASS: it says the real environment refused, not that the experiment passed.
    // A downstream role erroring because its input never arrived stays visible in `children`.
    let failed_run = codes.iter().any(|code| !matches!(*code, 0 | 2));
    let blocked_run = !failed_run && codes.contains(&2);
    let passed = codes.iter().all(|code| *code == 0);
    println!(
        "{}",
        json!({
            "status": if passed {
                "COORDINATOR_REAPED"
            } else if blocked_run {
                // A blocked role is the real reason; a downstream role that then failed because its
                // input never arrived stays visible in `children`.
                "COORDINATOR_BLOCKED"
            } else {
                "COORDINATOR_CHILD_FAILED"
            },
            "role": "coordinator",
            "pid": std::process::id(),
            "family": family.label(),
            "monotonic_ms": clock.elapsed_ms(),
            "namespace": {
                "userns": userns,
                "netns": netns,
                "host_userns": host_userns,
                "host_netns": host_netns,
                "owner_userns": owner,
                "distinct_from_anchor": userns != host_userns && netns != host_netns,
                "checked_with": "fstatfs(fd).f_type == nsfs && fstat(fd).st_ino",
                "source": "inherited pre-unshare descriptors",
                "inherited_by_children": false,
                "proc_parent_read": false,
            },
            "uid_map_host_uid": host_uid,
            "inherited_fds": fds,
            "caps_inherited": caps_json(inherited),
            "caps_after": caps_json(caps()?),
            "nnp": nnp()?,
            "loopback": {
                "index": lo.index,
                "up": lo.up,
                "up_before": before.up,
                "addresses": lo.addresses.iter().map(|ip| ip.to_string()).collect::<Vec<_>>(),
            },
            "children": { "fixture_exit": codes[0], "actor_exit": codes[1], "blocked": blocked_run, "failed": failed_run },
            "anchors_unchanged": anchors_kept,
            "namespace_unchanged": namespace_unchanged,
            "work_dir_removed": true,
            "nested_user_namespace_created_here": false,
            "host_check_owner": "outside_runner",
            "synthetic_os": false,
            "socket_test_spy": false,
            "runtime_fake_permit": false,
        })
    );
    // The experiment's own invariants are checked after the summary so a refusal is still evidence.
    require(anchors_kept && namespace_unchanged, "HOST_CHANGED")?;
    if blocked_run {
        return Err(blocked("BLOCKED_ACTOR"));
    }
    require(passed, "CHILD_FAILED")
}
struct WorkDirectory(Option<PathBuf>);
impl WorkDirectory {
    fn remove(&mut self) -> Result<()> {
        if let Some(path) = &self.0 {
            fs::remove_dir_all(path).map_err(|_| invalid("CLEANUP"))?;
            self.0 = None;
        }
        Ok(())
    }
}
impl Drop for WorkDirectory {
    fn drop(&mut self) {
        if self.0.is_some() {
            let removed = self.remove().is_ok();
            println!(
                "{}",
                json!({
                    "status": "COORDINATOR_ERROR_CLEANUP",
                    "role": "coordinator",
                    "work_dir_removed": removed,
                })
            );
        }
    }
}

struct Children(Vec<Child>);
impl Drop for Children {
    fn drop(&mut self) {
        for child in &mut self.0 {
            if child.try_wait().ok().flatten().is_none() {
                let _ = child.kill();
            }
            let _ = child.wait();
        }
    }
}

fn spawn(exe: &Path, args: &[String]) -> Result<Child> {
    Command::new(exe)
        .args(args)
        .spawn()
        .map_err(|_| invalid("SPAWN"))
}
/// Recorded immediately before one `spawn`: which open descriptors the child will actually receive.
/// This is a read of the real flags, not a restatement of the rule, and a failing query is an error.
fn inherited_table(pass: &[RawFd], sealed: &[RawFd]) -> Result<Value> {
    let mut inheritable = Vec::new();
    let mut leaked = Vec::new();
    for fd in open_fds()? {
        if fd <= 2 || !descriptor_cloexec(fd)? {
            inheritable.push(fd);
            if fd > 2 && !pass.contains(&fd) {
                leaked.push(fd);
            }
        }
    }
    require(leaked.is_empty(), "FD_LEAK")?;
    Ok(json!({
        "declared_pass": pass,
        "sealed_before_spawn": sealed,
        "inheritable": inheritable,
        "leaked_inheritable": leaked,
        "rule": "stdio + the one channel end this child is told to use; anchors stay CLOEXEC",
    }))
}
fn reap(children: &mut [Child], deadline: Instant) -> Result<Vec<i32>> {
    let result = (|| {
        let mut codes = Vec::with_capacity(children.len());
        for child in children.iter_mut() {
            loop {
                match child.try_wait().map_err(|_| invalid("WAIT"))? {
                    Some(status) => {
                        codes.push(status.code().unwrap_or(-1));
                        break;
                    }
                    None => {
                        require(Instant::now() < deadline, "CHILD_TIMEOUT")?;
                        std::thread::sleep(Duration::from_millis(20));
                    }
                }
            }
        }
        Ok(codes)
    })();
    if result.is_err() {
        for child in children.iter_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
    result
}

// ---------------------------------------------------------------- fixture

fn fixture(args: &[String], start: Instant) -> Result<()> {
    require(args.len() == 5, "FIXTURE_ARGUMENTS")?;
    crate::permit::fixture_build_authority()?;
    let family = Family::parse(&args[1])?;
    let host_userns = number(&args[2])?;
    let host_netns = number(&args[3])?;
    let channel = fd_number(&args[4])?;
    let clock = Clock {
        start,
        limit: FAMILY_DEADLINE,
    };
    // Any extra inherited descriptor is a copy this role never asked for; close it before reading
    // facts so nothing below can accidentally act on the coordinator's table.
    let inherited_fds = claim_inherited(channel)?;
    let (userns, netns) = current_namespaces(host_userns, host_netns)?;
    let owner = owner_userns()?;
    require(owner == userns, "OWNER_MISMATCH")?;
    let host_uid = uid_map()?;
    let inherited = caps()?;
    // CAP_NET_RAW only: exactly the capability an unprivileged process must not hold.
    restrict_role("fixture", CAP_NET_RAW)?;
    let kept = caps()?;
    let nnp_value = nnp()?;

    let mut payload = [0u8; ANNOUNCEMENT];
    // A missing transfer means the Actor never reached the fault (it reported why itself); the
    // fixture refuses and injects nothing.
    let received = scm_recv(channel, &mut payload)?.ok_or(blocked("BLOCKED_NO_TRANSFER"))?;
    // SAFETY: the descriptor was received into this process and is owned from here on.
    let owned = unsafe { OwnedFd::from_raw_fd(received) };
    let fact = socket_fact(owned.as_raw_fd())?;
    let announced = decode_announcement(&payload)?;
    let matched = announced.family == family.byte()
        && announced.dev == fact.dev
        && announced.inode == fact.inode
        && announced.port == fact.tuple.port()
        && announced.v6only == fact.v6only
        && announced.ip == ip_bytes(fact.tuple.ip())
        && fact.tuple == family.socket(PORTS[1])
        && fact.device.is_lo();
    require(matched, "FIXTURE_MISMATCH")?;
    crate::permit::fixture_build_authority()?;
    clock.now()?;
    // SAFETY: one clear on the received reference; a null pointer with length 0 means "unbind".
    let rc = unsafe {
        libc::setsockopt(
            owned.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            std::ptr::null(),
            0,
        )
    };
    // Captured before any later syscall can overwrite this thread's errno.
    let errno = if rc == 0 {
        0
    } else {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    };
    let readback = DeviceFact::read(owned.as_raw_fd());
    let cleared = rc == 0 && readback.is_absent();
    // Close our duplicate before reporting, so the Actor is the only owner from this point on.
    drop(owned);
    let mut ack = [0u8; ACK];
    ack[..4].copy_from_slice(b"FDAK");
    ack[4..8].copy_from_slice(&rc.to_be_bytes());
    ack[8..12].copy_from_slice(&errno.to_be_bytes());
    ack[12..14].copy_from_slice(&(readback.bytes.len() as u16).to_be_bytes());
    message_send(channel, &ack)?;
    println!(
        "{}",
        json!({
            "status": if matched && cleared { "FIXTURE_UNBOUND" } else { "FIXTURE_REFUSED" },
            "role": "fixture",
            "pid": std::process::id(),
            "family": family.label(),
            "monotonic_ms": clock.elapsed_ms(),
            "namespace": {
                "userns": userns, "netns": netns, "host_userns": host_userns, "host_netns": host_netns,
                "owner_userns": owner, "owner_matches": owner == userns,
            },
            "uid_map_host_uid": host_uid,
            "caps_inherited": caps_json(inherited),
            "caps_kept": caps_json(kept),
            "nnp": nnp_value,
            "inherited_fds": inherited_fds,
            "received": fact_json(&fact),
            "announcement_matched": matched,
            "transfer": { "scheme": "SCM_RIGHTS", "descriptors": 1, "cmsg_cloexec": fact.cloexec, "truncation_validation": "scm_recv rejects MSG_CTRUNC and MSG_TRUNC" },
            "unbind": {
                "option": "SO_BINDTODEVICE",
                "argument": "NULL/0",
                "calls": 1,
                "return_code": rc,
                "errno": errno,
                "readback": readback.json(),
            },
            "original_owner": "actor_node",
            "duplicate_closed": true,
        })
    );
    require(matched, "FIXTURE_MISMATCH")?;
    require(cleared, "FIXTURE_UNBIND")
}

// ---------------------------------------------------------------- actor

/// Facts every actor report carries, so a blocked run is still evidence.
struct Namespace {
    userns: u64,
    netns: u64,
    host_userns: u64,
    host_netns: u64,
    owner: u64,
    host_uid: u32,
}
impl Namespace {
    fn json(&self) -> Value {
        json!({
            "userns": self.userns,
            "netns": self.netns,
            "host_userns": self.host_userns,
            "host_netns": self.host_netns,
            "owner_userns": self.owner,
            "owner_matches": self.owner == self.userns,
            "uid_map_host_uid": self.host_uid,
        })
    }
}
/// Real SDK constructor error; no speculative capability diagnosis or extra socket probe.
fn binding_refused(
    namespace: &Namespace,
    inherited_fds: &Value,
    family: Family,
    role: usize,
    error: Error,
) -> Result<()> {
    println!(
        "{}",
        json!({"status":"FAILED", "role":"actor", "pid":std::process::id(),
        "family":family.label(), "field":"not_built", "role_index":role,
        "namespace":namespace.json(), "inherited_fds":inherited_fds,
        "production_error":describe(&error), "diagnostic_probe":false,
        "fault_injected":false})
    );
    Err(error)
}

fn actor(args: &[String], start: Instant) -> Result<()> {
    require(args.len() == 5, "ACTOR_ARGUMENTS")?;
    let authority = crate::permit::fixture_build_authority()?;
    let work = PathBuf::from(&args[0]);
    let family = Family::parse(&args[1])?;
    let host_userns = number(&args[2])?;
    let host_netns = number(&args[3])?;
    let channel = fd_number(&args[4])?;
    let clock = Clock {
        start,
        limit: Duration::from_secs(25),
    };
    let inherited_fds = claim_inherited(channel)?;
    let (userns, netns) = current_namespaces(host_userns, host_netns)?;
    let owner = owner_userns()?;
    require(owner == userns, "OWNER_MISMATCH")?;
    let host_uid = uid_map()?;
    let inherited = caps()?;
    // The Actor keeps nothing: `HostPermit::isolated_fixture` re-checks all five sets are zero.
    restrict_role("actor", 0)?;
    let actor_caps = caps()?;
    let actor_nnp = nnp()?;
    let namespace = Namespace {
        userns,
        netns,
        host_userns,
        host_netns,
        owner,
        host_uid,
    };
    let lo = loopback()?;
    let (wall, now) = clock.now()?;

    let identities = ROLES
        .iter()
        .map(|role| bee_local_config::identity::create(&work.join(format!("identity-{role}"))))
        .collect::<Result<Vec<_>>>()?;
    let keys = [
        identities[0].public(),
        identities[1].public(),
        identities[2].public(),
    ];
    require(
        keys[0] != keys[1] && keys[1] != keys[2] && keys[0] != keys[2],
        "IDENTITY_COLLISION",
    )?;
    let root = Identity::generate()?;
    let network = network_id(&root.public());
    let context = Context {
        keys,
        pins: authority.pins,
        cleanup_id: authority.cleanup_id,
        network,
        root: root.public(),
        family,
        index: lo.index,
        created_at: authority.created_at,
        expires_at: authority.expires_at,
        host_userns,
        host_netns,
        work,
    };
    let tickets = identities
        .iter()
        .map(|identity| ticket(&root, identity, network, wall))
        .collect::<Result<Vec<_>>>()?;
    println!(
        "{}",
        json!({
            "status":"ACTOR_IDENTITIES_FROZEN", "role":"actor", "family":family.label(),
            "scope":"three SDK roles in one isolated Actor, not three physical hosts",
            "network":hex(&context.network), "authority_public":hex(&context.root),
            "role_public_keys":keys.iter().map(|key| hex(key)).collect::<Vec<_>>(),
            "role_node_ids":keys.iter().map(|key| hex(&node_id(key))).collect::<Vec<_>>(),
            "created_at":context.created_at, "expires_at":context.expires_at,
            "cleanup_id":hex(&context.cleanup_id),
            "source_pin":hex(&context.pins.source), "review_pin":hex(&context.pins.review),
            "authorization_pin":hex(&context.pins.authorization), "private_material_logged":false,
        })
    );
    let mut nodes = Vec::with_capacity(3);
    for (role, identity) in identities.into_iter().enumerate() {
        println!(
            "{}",
            json!({"status":"ACTOR_STAGE", "role":"actor", "pid":std::process::id(),
            "stage":"binding", "node_role":ROLES[role], "monotonic_ms":clock.elapsed_ms()})
        );
        match context.node(role, identity, tickets[role].clone(), wall, now) {
            Ok(node) => {
                nodes.push(node);
                println!(
                    "{}",
                    json!({"status":"ACTOR_STAGE", "role":"actor", "pid":std::process::id(),
                    "stage":"bound", "node_role":ROLES[role], "monotonic_ms":clock.elapsed_ms()})
                );
            }
            Err(error) => {
                return binding_refused(&namespace, &inherited_fds, family, role, error);
            }
        }
    }
    let ids = [nodes[0].id(), nodes[1].id(), nodes[2].id()];
    require(
        ids.iter()
            .zip(keys.iter())
            .all(|(id, key)| *id == node_id(key)),
        "IDENTITY_CONTEXT",
    )?;

    // Real Authority tickets for every role: the host admits each pinned subject first, then the
    // two real adjacencies additionally become Neighbors with a locally configured tuple.
    for (role, node) in nodes.iter_mut().enumerate() {
        for (other, ticket) in tickets.iter().enumerate() {
            if other != role {
                node.admit_member_ticket(ticket.clone(), wall, now)?;
            }
        }
    }
    for (source, peer) in [(0, 1), (1, 0), (1, 2), (2, 1)] {
        let admitted = nodes[source].add_bootstrap(
            tickets[peer].clone(),
            vec![family.socket(PORTS[peer])],
            wall,
            now,
        )?;
        require(admitted == ids[peer], "BOOTSTRAP")?;
    }
    // A reaches B through R, and B answers through R; R already knows both direct hops.
    nodes[0].set_route(ids[2], ids[1])?;
    nodes[2].set_route(ids[0], ids[1])?;
    println!(
        "{}",
        json!({"status":"ACTOR_STAGE", "role":"actor", "pid":std::process::id(),
        "stage":"neighbors_begin", "monotonic_ms":clock.elapsed_ms()})
    );
    // Hop epochs do not replace the configured tuple's independent return-path proof.
    for node in &mut nodes {
        node.probe_all(wall, now)?;
    }
    drive(&mut nodes, &clock, |nodes, now| {
        (0..3).all(|source| {
            (0..3).filter(|peer| adjacent(source, *peer)).all(|peer| {
                nodes[source]
                    .transports
                    .neighbors
                    .get(&ids[peer])
                    .is_some_and(|neighbor| {
                        neighbor
                            .validated
                            .get(&(0, family.socket(PORTS[peer])))
                            .is_some_and(|until| *until > now)
                    })
            })
        })
    })?;
    println!(
        "{}",
        json!({"status":"ACTOR_STAGE", "role":"actor", "pid":std::process::id(),
        "stage":"return_paths_ready", "monotonic_ms":clock.elapsed_ms()})
    );
    // One initiator per real adjacency; the responder side gets its own epoch from the handshake.
    for (source, peer) in [(0, 1), (2, 1)] {
        if nodes[source].neighbor_epoch(ids[peer]).is_none() {
            match nodes[source].begin_neighbor(ids[peer], wall, now) {
                Ok(_) | Err(Error::Invalid("HOP_HANDSHAKE_BUSY")) => {}
                Err(error) => return Err(error),
            }
        }
    }
    drive(&mut nodes, &clock, |nodes, _| {
        (0..3).all(|source| {
            (0..3)
                .filter(|peer| adjacent(source, *peer))
                .all(|peer| nodes[source].neighbor_epoch(nodes[peer].id()).is_some())
        })
    })?;
    println!(
        "{}",
        json!({"status":"ACTOR_STAGE", "role":"actor", "pid":std::process::id(),
        "stage":"neighbors_ready_sessions_begin", "monotonic_ms":clock.elapsed_ms()})
    );
    // This static fixture establishes one demand at a time within the unchanged 32/s budget.
    let (_, settle) = clock.now()?;
    drive(&mut nodes, &clock, |_, now| now >= settle + 1000)?;
    for peer in [1, 2] {
        let (wall, now) = clock.now()?;
        nodes[0].begin_session(ids[peer], wall, now)?;
        drive(&mut nodes, &clock, |nodes, _| {
            nodes[0].session_epoch(ids[peer]).is_some()
                && nodes[0].session_epoch(ids[peer]) == nodes[peer].session_epoch(ids[0])
        })?;
        let (_, settle) = clock.now()?;
        drive(&mut nodes, &clock, |_, now| now >= settle + 500)?;
    }

    let (wall, now) = clock.now()?;
    println!(
        "{}",
        json!({"status":"ACTOR_STAGE", "role":"actor", "pid":std::process::id(),
        "stage":"sessions_ready_paths_begin", "monotonic_ms":clock.elapsed_ms()})
    );
    let relayed = nodes[0].install(vec![ids[0], ids[1], ids[2]], 60, wall, now)?;
    let old_path = nodes[0].pending.values().find_map(|pending| {
        let envelope = bee_core::control::Envelope::decode(&pending.packet.bytes, &nodes[1].trust, wall).ok()?;
        (pending.packet.next == ids[1] && pending.packet.address == family.socket(PORTS[1])
            && matches!(&envelope.payload, bee_core::control::Payload::Request(request) if request.path == relayed))
            .then(|| (pending.packet.clone(), envelope))
    }).ok_or(invalid("SIGNED_PATH_NOT_CAPTURED"))?;
    drive(&mut nodes, &clock, |nodes, now| {
        nodes[0].is_active(relayed, now)
    })?;
    let (wall, now) = clock.now()?;
    let inspector = nodes[0].install(vec![ids[0], ids[1]], 60, wall, now)?;
    drive(&mut nodes, &clock, |nodes, now| {
        nodes[0].is_active(relayed, now) && nodes[0].is_active(inspector, now)
    })?;

    let (wall, now) = clock.now()?;
    let old_ready = nodes[2].responses.values().flat_map(|cached| &cached.output).find_map(|packet| {
        let envelope = bee_core::control::Envelope::decode(&packet.bytes, &nodes[1].trust, wall).ok()?;
        (packet.next == ids[1] && packet.address == family.socket(PORTS[1])
            && matches!(&envelope.payload, bee_core::control::Payload::Ready { path, .. } if *path == relayed))
            .then(|| (packet.clone(), envelope))
    }).ok_or(invalid("SIGNED_READY_NOT_CAPTURED"))?;
    // Envelope::decode verifies through Trust::verify, not just wire deserialization.
    for saved in [&old_path, &old_ready] {
        let mut altered = saved.0.bytes.clone();
        *altered.last_mut().ok_or(invalid("EMPTY_SIGNED_CONTROL"))? ^= 1;
        require(
            bee_core::control::Envelope::decode(&altered, &nodes[1].trust, wall).is_err(),
            "BAD_CONTROL_SIGNATURE_ACCEPTED",
        )?;
    }
    let generation = nodes[0]
        .path_transport(relayed, family.is_v6(), now)?
        .generation;
    require(
        old_path.1.payload.path() == Some((relayed, generation))
            && old_ready.1.payload.path() == Some((relayed, generation)),
        "OLD_GENERATION",
    )?;
    let last_signed_sequence = nodes[1]
        .responses
        .values()
        .flat_map(|cached| &cached.output)
        .filter_map(|packet| {
            bee_wire::envelope::SignedFrame::decode(&packet.bytes, bee_core::control::UDP_MAX).ok()
        })
        .filter(|frame| *frame.origin_public == keys[1])
        .map(|frame| frame.sequence)
        .max()
        .ok_or(invalid("JOURNAL_UNUSED"))?;
    println!(
        "{}",
        json!({"status":"ACTOR_STAGE", "role":"actor", "pid":std::process::id(),
        "stage":"paths_ready_data_begin", "monotonic_ms":clock.elapsed_ms()})
    );
    let inspector_packet = packet(family, b"joint inspector data");
    let relayed_packet = packet(family, b"joint relayed data");
    require(
        inspector_packet.len() + relayed_packet.len() <= BUSINESS_LIMIT,
        "BUSINESS_LIMIT",
    )?;
    let inspector_frame =
        nodes[0].send_ip(inspector, &inspector_packet, 8, Some(family.is_v6()), now)?;
    let now = drive(&mut nodes, &clock, |nodes, _| !nodes[1].inbox.is_empty())?;
    nodes[0].send_ip(relayed, &relayed_packet, 8, Some(family.is_v6()), now)?;
    drive(&mut nodes, &clock, |nodes, _| !nodes[2].inbox.is_empty())?;
    let delivered = nodes[2].receive_ip().ok_or(invalid("RELAY_DELIVERY"))?;
    require(
        delivered.packet == relayed_packet
            && delivered.peer == ids[0]
            && delivered.ingress == ids[1],
        "RELAY_CONTEXT",
    )?;
    require(
        nodes[1]
            .inbox
            .front()
            .is_some_and(|received| received.packet == inspector_packet),
        "INSPECTOR_CACHE",
    )?;

    println!(
        "{}",
        json!({"status":"ACTOR_STAGE", "role":"actor", "pid":std::process::id(),
        "stage":"data_ready", "monotonic_ms":clock.elapsed_ms()})
    );
    // The faulted socket must be one the field really used for building and for DATA.
    let stats = &nodes[1].stats;
    require(
        stats.cookies_validated > 0
            && stats.signature_checks > 0
            && stats.udp_sent_frames > 0
            && stats.wire_sent_data > 0
            && stats.forwarded > 0
            && stats.delivered > 0,
        "SOCKET_UNUSED",
    )?;
    let before = nodes[1].resources();
    let active_labels: Vec<_> = nodes[1]
        .path_runtime
        .paths
        .labels
        .bindings()
        .filter(|(_, binding)| binding.state == bee_core::label::State::Active)
        .map(|(label, binding)| (label, binding.path, binding.generation))
        .collect();
    require(
        active_labels.iter().any(|(_, path, _)| *path == relayed)
            && active_labels.iter().any(|(_, path, _)| *path == inspector),
        "ACTIVE_LABELS_MISSING",
    )?;
    require(
        before.inbox > 0
            && before.labels > 0
            && before.paths > 0
            && before.sessions > 0
            && before.hop_epochs > 0
            && before.neighbors > 0,
        "INSPECTOR_EMPTY",
    )?;
    let fact = {
        let socket = nodes[1]
            .transports
            .sockets
            .first()
            .ok_or(invalid("NO_SOCKET"))?;
        let fact = socket_fact(socket.as_raw_fd())?;
        require(
            fact.tuple == family.socket(PORTS[1])
                && fact.device.is_lo()
                && fact.v6only == u8::from(family.is_v6()),
            "FAULT_SOCKET",
        )?;
        fact
    };
    let witness = nodes[1]
        .native_io
        .native
        .as_ref()
        .ok_or(invalid("NO_NATIVE"))?
        .clone();
    println!(
        "{}",
        json!({
            "status": "BEFORE_FAULT",
            "role": "actor",
            "pid": std::process::id(),
            "family": family.label(),
            "wall": wall,
            "monotonic_ms": clock.elapsed_ms(),
            "namespace": namespace.json(),
            "inherited_fds": inherited_fds,
            "caps_inherited": caps_json(inherited),
            "caps_actor": caps_json(actor_caps),
            "nnp": actor_nnp,
            "authority": "fixed_build_hash_bound_operator_document",
            "source_pin": hex(&context.pins.source),
            "review_pin": hex(&context.pins.review),
            "authorization_pin": hex(&context.pins.authorization),
            "cleanup_id": hex(&context.cleanup_id),
            "roles": ROLES,
            "ports": PORTS,
            "loopback_index": lo.index,
            "sessions": {
                "relayed_ab": nodes[0].session_epoch(ids[2]).is_some()
                    && nodes[2].session_epoch(ids[0]).is_some(),
                "inspector_ar": nodes[0].session_epoch(ids[1]).is_some()
                    && nodes[1].session_epoch(ids[0]).is_some(),
                "neighbor_hauth": nodes[0].neighbor_epoch(ids[1]).is_some()
                    && nodes[1].neighbor_epoch(ids[0]).is_some()
                    && nodes[1].neighbor_epoch(ids[2]).is_some()
                    && nodes[2].neighbor_epoch(ids[1]).is_some(),
            },
            "paths": { "relayed": hex(&relayed), "inspector": hex(&inspector) },
            "data": {
                "inspector_bytes": inspector_packet.len(),
                "relayed_bytes": relayed_packet.len(),
                "inspector_sha256": hex(&Sha256::digest(&inspector_packet)[..]),
                "relayed_sha256": hex(&Sha256::digest(&delivered.packet)[..]),
                "relayed_ingress": "R",
                "inspector_wire_frame_bytes": inspector_frame.len(),
            },
            "inspector_resources": resources_json(&before),
            "active_labels":active_labels.iter().map(|(label,path,generation)|json!({
                "label":label,"path":hex(path),"generation":generation,"state":"active"})).collect::<Vec<_>>(),
            "inspector_stats": {
                "cookies_validated": stats.cookies_validated,
                "signature_checks": stats.signature_checks,
                "udp_sent_frames": stats.udp_sent_frames,
                "wire_sent_data": stats.wire_sent_data,
                "forwarded": stats.forwarded,
                "delivered": stats.delivered,
            },
            "fault_socket": fact_json(&fact),
        })
    );

    // Exactly one reference of that socket, one clear in the fixture, nothing else.
    scm_send(channel, fact.fd, &announce(&fact))?;
    let mut ack = [0u8; ACK];
    message_recv(channel, &mut ack)?;
    let ack = decode_ack(&ack)?;
    // SAFETY: closing our inherited channel end; the Node never owned it.
    unsafe { libc::close(channel) };
    require(ack.rc == 0 && ack.readback == 0, "FIXTURE_DID_NOT_CLEAR")?;
    let after = socket_fact(fact.fd)?;
    require(
        after.dev == fact.dev
            && after.inode == fact.inode
            && after.tuple == fact.tuple
            && after.nonblock
            && after.cloexec
            && after.v6only == fact.v6only,
        "SOCKET_CHANGED",
    )?;
    require(after.device.is_absent(), "DEVICE_NOT_CLEARED")?;

    // The production failure chain, entered through the public Node API only.
    let (wall, now) = clock.now()?;
    let failed = nodes[1]
        .poll(wall, now)
        .err()
        .ok_or(invalid("POLL_ACCEPTED"))?;
    // Immediately after the refusal: no diagnostic file open may reuse the freed number.
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: stat is writable storage; a closed descriptor fails before writing anything.
    let gone = unsafe { libc::fstat(fact.fd, stat.as_mut_ptr()) };
    let gone_errno = std::io::Error::last_os_error().raw_os_error();
    require(
        matches!(
            failed,
            Error::Transport(bee_core::TransportError::PolicyClosed)
        ),
        "POLL_ERROR",
    )?;
    require(witness.check().is_err(), "WITNESS_STILL_OPEN")?;
    require(
        gone != 0 && gone_errno == Some(libc::EBADF),
        "SDK_FD_STILL_OPEN",
    )?;
    require(
        nodes[1]
            .addresses()
            .map_err(|_| invalid("ADDRESSES"))?
            .is_empty(),
        "ADDRESSES",
    )?;
    require(nodes[1].member_count().is_none(), "MEMBERSHIP")?;
    require(
        nodes[1].mesh_controller_resources().is_none() && nodes[1].inbox.is_empty(),
        "METADATA",
    )?;
    require(
        nodes[1].path_runtime.paths.active_count() == 0,
        "PATH_STILL_ACTIVE",
    )?;
    require(
        active_labels.iter().all(|(label, path, generation)| {
            nodes[1]
                .path_runtime
                .paths
                .labels
                .bindings()
                .any(|(actual, binding)| {
                    actual == *label
                        && binding.path == *path
                        && binding.generation == *generation
                        && matches!(
                            binding.state,
                            bee_core::label::State::Draining | bee_core::label::State::Quarantine
                        )
                })
        }),
        "LABEL_RETIREMENT",
    )?;
    let after_retirement = nodes[1].resources();
    // Installer tombstones stay; every live object is gone.
    require(
        after_retirement.paths > 0
            && after_retirement.inbox == 0
            && after_retirement.sessions == 0
            && after_retirement.neighbors == 0
            && after_retirement.hop_epochs == 0
            && after_retirement.pending == 0
            && after_retirement.responses == 0,
        "RETIREMENT",
    )?;
    require(nodes[1].receive_ip().is_none(), "DELIVERY_AFTER_RETIREMENT")?;
    let sent_before = nodes[1].stats.udp_sent_frames;
    let business_refused = nodes[1]
        .send_ip(relayed, &relayed_packet, 8, Some(family.is_v6()), now)
        .err()
        .ok_or(invalid("BUSINESS_SEND_AFTER_RETIREMENT"))?;
    require(
        matches!(
            business_refused,
            Error::Transport(bee_core::TransportError::PolicyClosed)
        ),
        "BUSINESS_SEND_ERROR",
    )?;
    let stable_resources = resources_json(&nodes[1].resources());
    for (source, saved) in [(0, &old_path), (2, &old_ready)] {
        nodes[source].transmit_bytes(ids[1], family.socket(PORTS[1]), &saved.0.bytes, now)?;
        let mut late = saved.0.bytes.clone();
        let denied = nodes[1]
            .native_operation(|node| {
                node.datagram_at_from(
                    0,
                    family.socket(PORTS[source]),
                    &mut late,
                    wall,
                    now,
                    (true, None),
                )
            })
            .err()
            .ok_or(invalid("LATE_CONTROL_ACCEPTED"))?;
        require(
            matches!(
                denied,
                Error::Transport(bee_core::TransportError::PolicyClosed)
            ),
            "LATE_CONTROL_ERROR",
        )?;
        require(
            resources_json(&nodes[1].resources()) == stable_resources
                && nodes[1].stats.udp_sent_frames == sent_before,
            "LATE_CONTROL_REVIVED",
        )?;
    }
    let refused = nodes[1]
        .add_peer(ids[2], vec![family.socket(PORTS[2])])
        .err()
        .ok_or(invalid("SEND_AFTER_RETIREMENT"))?;
    require(
        matches!(
            refused,
            Error::Transport(bee_core::TransportError::PolicyClosed)
        ),
        "SEND_ERROR",
    )?;
    let (_, now) = clock.now()?;
    require(
        !nodes[1].is_active(inspector, now) && !nodes[1].is_active(relayed, now),
        "PATH_REVIVED",
    )?;
    let journal_path = context.work.join(format!("journal-{}", ROLES[1]));
    let before_journal = fs::read(&journal_path)?;
    let management = context.management(1);
    let range =
        Journal::open_member(&journal_path, network, ids[1], false, &management)?.reserve(1)?;
    require(
        range.start > last_signed_sequence,
        "JOURNAL_SEQUENCE_REUSED",
    )?;
    let after_journal = fs::read(&journal_path)?;
    drop(Journal::open_member(
        &journal_path,
        network,
        ids[1],
        false,
        &management,
    )?);
    require(
        before_journal != after_journal,
        "JOURNAL_GENERATION_UNCHANGED",
    )?;
    let rebuilt = Node::bind_native_member(
        bee_local_config::identity::load(&context.work.join("identity-R"))?,
        enrollment::Config {
            ticket: tickets[1].clone(),
            authorities: vec![context.root],
            sequence_file: journal_path.clone(),
            management,
        },
        &[family.socket(PORTS[1])],
        Limits::default(),
        witness.clone(),
        wall,
        now,
    )
    .err()
    .ok_or(invalid("CLOSED_CAP_REBUILD_ACCEPTED"))?;
    require(
        matches!(
            rebuilt,
            Error::Transport(bee_core::TransportError::PolicyClosed)
        ),
        "CLOSED_CAP_REBUILD_ERROR",
    )?;
    require(
        fs::read(&journal_path)? == after_journal,
        "CLOSED_REBUILD_CHANGED_JOURNAL",
    )?;

    println!(
        "{}",
        json!({
            "status": "ACTOR_RETIRED",
            "role": "actor",
            "pid": std::process::id(),
            "family": family.label(),
            "monotonic_ms": clock.elapsed_ms(),
            "fixture": { "return_code": ack.rc, "errno": ack.errno, "readback_bytes": ack.readback },
            "sdk_fd": {
                "inode": fact.inode,
                "device_before": fact.device.json(),
                "device_after": after.device.json(),
                "dev_inode_tuple_flags_unchanged": true,
                "descriptor_absent_before_drop": true,
            },
            "failure": {
                "entry": "node.poll",
                "code": "NATIVE_CLOSED",
                "trigger": "SO_BINDTODEVICE readback no longer names lo",
                "shared_cap_closed": witness.check().is_err(),
            },
            "refused": {
                "receive_ip": null,
                "add_peer": "NATIVE_CLOSED",
                "send_ip": "NATIVE_CLOSED",
                "affected_socket_sent_frames_unchanged": nodes[1].stats.udp_sent_frames == sent_before,
                "replayed_path_active": false,
            },
            "resources_after": resources_json(&after_retirement),
            "paths_after_are_tombstones": true,
            "active_labels_retired_without_generation_reset":true,
            "installer_zeroed": false,
            "journal_rebuild": {
                "reopen": "opened",
                "last_real_signed_sequence": last_signed_sequence,
                "reserved_range_start": range.start,
                "generation_advanced": true,
                "reserved_range_above_real_signed_sequence": range.start > last_signed_sequence,
                "closed_cap_rebuild": "NATIVE_CLOSED",
                "closed_rebuild_journal_unchanged": true,
            },
            "frame_replay_checked": true,
            "frame_replay": {
                "captured_from": "actual pending PATH Request and cached READY production outputs before fault",
                "signatures_checked_before_fault": true,
                "mutated_signatures_rejected_before_fault": true,
                "path": hex(&relayed), "generation": generation,
                "path_message_id": hex(&old_path.1.id), "ready_message_id": hex(&old_ready.1.id),
                "late_real_udp_send": true,
                "receiver_entry": "native_operation -> production private datagram_at, explicit after SDK FD close",
                "receiver_results": ["NATIVE_CLOSED", "NATIVE_CLOSED"],
                "resources_unchanged": true,
            },
            "synthetic_os": false,
            "socket_test_spy": false,
            "runtime_fake_permit": false,
            "native_mesh_go": false,
        })
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_are_strict_numbers_and_family_codes() {
        for text in [
            "",
            "+1",
            "-1",
            " 1",
            "1 ",
            "0x1",
            "1e3",
            "9999999999999999999999",
        ] {
            assert!(
                matches!(number(text), Err(Error::Invalid("NUMBER_ARGUMENT"))),
                "{text}"
            );
        }
        assert_eq!(number("0").ok(), Some(0));
        assert_eq!(number("4294967296").ok(), Some(4294967296));
        for text in ["0", "2", "128", "-3", "3x"] {
            assert!(fd_number(text).is_err(), "{text}");
        }
        assert_eq!(fd_number("3").ok(), Some(3));
        assert_eq!(fd_number("127").ok(), Some(127));
        assert_eq!(Family::parse("4").map(Family::argument).ok(), Some("4"));
        assert_eq!(Family::parse("6").map(Family::argument).ok(), Some("6"));
        assert!(Family::parse("64").is_err());
        assert!(Family::parse("ipv4").is_err());
        assert_eq!(Family::V6.socket(47817).to_string(), "[::1]:47817");
        assert_eq!(Family::V4.socket(47819).to_string(), "127.0.0.1:47819");
        assert!(adjacent(0, 1) && adjacent(2, 1));
        assert!(!adjacent(0, 2) && !adjacent(1, 1));
    }

    #[test]
    fn announcement_roundtrips_and_rejects_foreign_bytes() {
        let fact = SocketFact {
            fd: -1,
            dev: 0x2b,
            inode: 0x1234_5678_9abc,
            tuple: "127.0.0.1:47819".parse().unwrap(),
            v6only: 0,
            nonblock: true,
            cloexec: true,
            device: DeviceFact {
                bytes: b"lo\0".to_vec(),
                errno: None,
            },
        };
        let announced = decode_announcement(&announce(&fact)).unwrap();
        assert_eq!(announced.family, 4);
        assert_eq!(announced.dev, fact.dev);
        assert_eq!(announced.inode, fact.inode);
        assert_eq!(announced.port, 47819);
        assert_eq!(announced.ip, ip_bytes(fact.tuple.ip()));
        assert!(fact.device.is_lo());
        // A 6-family announcement keeps the full 16-byte address.
        let six = SocketFact {
            fd: -1,
            dev: fact.dev,
            inode: fact.inode,
            tuple: "[::1]:47821".parse().unwrap(),
            v6only: 1,
            nonblock: true,
            cloexec: true,
            device: DeviceFact {
                bytes: b"lo".to_vec(),
                errno: None,
            },
        };
        assert_eq!(decode_announcement(&announce(&six)).unwrap().family, 6);
        assert!(six.device.is_lo());
        let mut bad = announce(&six);
        bad[..4].copy_from_slice(b"JFD2");
        assert!(decode_announcement(&bad).is_err());
        let mut bad = announce(&six);
        bad[4] = 5;
        assert!(decode_announcement(&bad).is_err());
        let mut bad = announce(&six);
        bad[5] = 2;
        assert!(decode_announcement(&bad).is_err());
        // A v4 announcement cannot carry a nonzero leading address prefix.
        let mut bad = announce(&fact);
        bad[32] = 1;
        assert!(decode_announcement(&bad).is_err());
        // A reported name that is not lo is not a bound-to-lo socket.
        let other = DeviceFact {
            bytes: b"eth0\0".to_vec(),
            errno: None,
        };
        assert!(!other.is_lo() && !other.is_absent());
        let absent = DeviceFact {
            bytes: Vec::new(),
            errno: None,
        };
        assert!(absent.is_absent());
        let denied = DeviceFact {
            bytes: Vec::new(),
            errno: Some(libc::ENODEV),
        };
        assert!(!denied.is_absent() && !denied.is_lo());
        let bad_fd = DeviceFact {
            bytes: Vec::new(),
            errno: Some(libc::EBADF),
        };
        assert!(!bad_fd.is_absent());
    }

    #[test]
    fn scm_transfers_one_descriptor_and_refuses_a_message_without_one() {
        let (left, right) = channel().unwrap();
        let file = fs::File::open("/proc/thread-self/status").unwrap();
        // The announcement is what the receiver compares; the descriptor identity is the file.
        let fact = SocketFact {
            fd: file.as_raw_fd(),
            dev: 0,
            inode: 0,
            tuple: "127.0.0.1:47817".parse().unwrap(),
            v6only: 0,
            nonblock: true,
            cloexec: true,
            device: DeviceFact {
                bytes: Vec::new(),
                errno: None,
            },
        };
        scm_send(left.as_raw_fd(), file.as_raw_fd(), &announce(&fact)).unwrap();
        let mut payload = [0u8; ANNOUNCEMENT];
        let received = scm_recv(right.as_raw_fd(), &mut payload).unwrap().unwrap();
        // SAFETY: the descriptor was received into this test and is owned here.
        let owned = unsafe { OwnedFd::from_raw_fd(received) };
        let mut sent = std::mem::MaybeUninit::<libc::stat>::uninit();
        let mut got = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: both buffers are writable storage for fstat on live descriptors.
        unsafe {
            assert_eq!(libc::fstat(file.as_raw_fd(), sent.as_mut_ptr()), 0);
            assert_eq!(libc::fstat(owned.as_raw_fd(), got.as_mut_ptr()), 0);
            let sent = sent.assume_init();
            let got = got.assume_init();
            assert_eq!((sent.st_dev, sent.st_ino), (got.st_dev, got.st_ino));
        }
        // The received copy is close-on-exec by construction (`MSG_CMSG_CLOEXEC`).
        // SAFETY: F_GETFD reads only the descriptor flag of this live FD.
        let descriptor = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_GETFD) };
        assert_ne!(descriptor & libc::FD_CLOEXEC, 0);
        assert_eq!(payload, announce(&fact));
        drop(owned);
        // A message carrying no descriptor is a refusal, and so is an ordered EOF.
        message_send(left.as_raw_fd(), b"no descriptor").unwrap();
        let mut short = [0u8; ANNOUNCEMENT];
        assert!(matches!(
            scm_recv(right.as_raw_fd(), &mut short),
            Err(Error::Invalid("SCM_CONTROL"))
        ));
        drop(left);
        assert!(matches!(scm_recv(right.as_raw_fd(), &mut short), Ok(None)));
        // The ack leg is a plain bounded message, not a descriptor transfer.
        let (left, right) = channel().unwrap();
        let mut ack = [0u8; ACK];
        ack[..4].copy_from_slice(b"FDAK");
        message_send(left.as_raw_fd(), &ack).unwrap();
        let mut back = [0u8; ACK];
        message_recv(right.as_raw_fd(), &mut back).unwrap();
        assert_eq!(back, ack);
        let decoded = decode_ack(&ack).unwrap();
        assert_eq!((decoded.rc, decoded.errno, decoded.readback), (0, 0, 0));
        let mut bad = ack;
        bad[..4].copy_from_slice(b"JAK2");
        assert!(decode_ack(&bad).is_err());
    }

    #[test]
    fn blocked_codes_are_the_only_blocked_outcome() {
        assert!(is_blocked(&blocked("BLOCKED_ACTOR")));
        assert!(!is_blocked(&invalid("CHILD_FAILED")));
        assert!(!is_blocked(&Error::Io(std::io::Error::from_raw_os_error(
            libc::EPERM
        ))));
        assert_eq!(
            describe(&Error::Io(std::io::Error::from_raw_os_error(libc::EPERM))),
            json!({"code": "IO", "errno": libc::EPERM})
        );
        assert_eq!(describe(&invalid("X")), json!({"code": "X"}));
    }

    #[test]
    fn a_refused_fact_path_keeps_its_real_errno() {
        // A permission refusal inside the new namespace must stay visible as EACCES, not as a
        // generic missing-fact code; ordinary absence keeps the static code.
        for errno in [libc::EACCES, libc::EPERM] {
            let error = fact_error(std::io::Error::from_raw_os_error(errno), "NS_NET");
            assert!(matches!(error, Error::Io(ref io) if io.raw_os_error() == Some(errno)));
            assert_eq!(describe(&error), json!({"code": "IO", "errno": errno}));
        }
        for errno in [libc::ENOENT, libc::ENODEV] {
            let error = fact_error(std::io::Error::from_raw_os_error(errno), "NS_NET");
            assert!(matches!(error, Error::Invalid("NS_NET")));
        }
    }

    #[test]
    fn the_child_pass_list_is_stdio_plus_its_own_channel_end() {
        let (kept, closed) = pass_list(&[0, 1, 2, 7, 9, 12], 9);
        assert_eq!(kept, vec![0, 1, 2, 9]);
        assert_eq!(closed, vec![7, 12]);
        // Without the channel end the whole table is unrequested.
        let (kept, closed) = pass_list(&[0, 1, 2, 5], 9);
        assert_eq!(kept, vec![0, 1, 2]);
        assert_eq!(closed, vec![5]);
        assert!(pass_list(&[], 4).0.is_empty());
    }

    // Process-wide descriptor tables and inheritable flags cannot be shared with other
    // libtest threads. This marker only dispatches an isolated test body, not product config.
    fn in_subprocess(test_name: &str) -> bool {
        const MARKER: &str = "MESH_JOINT_FD_TEST";
        if std::env::var(MARKER).as_deref() == Ok(test_name) {
            return false;
        }
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test_name, "--nocapture"])
            .env(MARKER, test_name)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => {
                    let output = child.wait_with_output().unwrap();
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    assert!(
                        output.status.success()
                            && stdout.contains("running 1 test")
                            && stdout.contains("test result: ok. 1 passed")
                            && stdout.contains(&format!("test {test_name} ... ok")),
                        "isolated test {test_name} failed: {}; stdout={stdout}; stderr={stderr}",
                        output.status
                    );
                    return true;
                }
                Ok(None) => {}
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("failed to wait for isolated test {test_name}: {error}");
                }
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("isolated test {test_name} exceeded its deadline");
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    #[test]
    fn inherited_flags_are_read_rather_than_assumed() {
        if in_subprocess("joint::tests::inherited_flags_are_read_rather_than_assumed") {
            return;
        }
        let (left, right) = channel().unwrap();
        // `channel` creates both ends close-on-exec, so the child would get nothing until the
        // coordinator clears it for exactly one child.
        assert!(descriptor_cloexec(left.as_raw_fd()).unwrap());
        set_cloexec(left.as_raw_fd(), false).unwrap();
        assert!(!descriptor_cloexec(left.as_raw_fd()).unwrap());
        set_cloexec(left.as_raw_fd(), true).unwrap();
        assert!(descriptor_cloexec(left.as_raw_fd()).unwrap());
        // A number that is no longer open reports closed rather than a stale flag.
        let number = left.as_raw_fd();
        drop((left, right));
        assert!(!descriptor_open(number));
        assert!(descriptor_cloexec(number).is_err());
    }

    #[test]
    fn sealing_makes_an_unrequested_descriptor_non_inheritable() {
        if in_subprocess("joint::tests::sealing_makes_an_unrequested_descriptor_non_inheritable") {
            return;
        }
        let leaked = fs::File::open("/proc/thread-self/status").unwrap();
        let (left, right) = channel().unwrap();
        set_cloexec(left.as_raw_fd(), false).unwrap();
        // Rust opens files CLOEXEC; manufacture an inheritable negative fixture.
        set_cloexec(leaked.as_raw_fd(), false).unwrap();
        assert!(!descriptor_cloexec(leaked.as_raw_fd()).unwrap());
        let sealed = seal_pass_list(left.as_raw_fd()).unwrap();
        assert!(sealed.contains(&leaked.as_raw_fd()));
        assert!(!sealed.contains(&left.as_raw_fd()));
        assert!(descriptor_cloexec(leaked.as_raw_fd()).unwrap());
        assert!(!descriptor_cloexec(left.as_raw_fd()).unwrap());
        // Re-running finds nothing left to seal, so the table is stable before the `exec`.
        assert!(seal_pass_list(left.as_raw_fd()).unwrap().is_empty());
        // A descriptor number outside the accepted range is refused outright.
        assert!(matches!(
            seal_pass_list(0),
            Err(Error::Invalid("CHANNEL_FD"))
        ));
        set_cloexec(left.as_raw_fd(), true).unwrap();
        drop((left, right, leaked));
    }
    #[test]
    fn sealing_fixture_does_not_change_another_callers_descriptor_flags() {
        if in_subprocess(
            "joint::tests::sealing_fixture_does_not_change_another_callers_descriptor_flags",
        ) {
            return;
        }
        let unrelated = fs::File::open("/proc/thread-self/status").unwrap();
        set_cloexec(unrelated.as_raw_fd(), false).unwrap();
        sealing_makes_an_unrequested_descriptor_non_inheritable();
        assert!(
            !descriptor_cloexec(unrelated.as_raw_fd()).unwrap(),
            "fixture must not mutate caller descriptor flags"
        );
    }

    #[test]
    fn truncated_payloads_and_oversized_ack_are_rejected_without_fd_leaks() {
        if in_subprocess(
            "joint::tests::truncated_payloads_and_oversized_ack_are_rejected_without_fd_leaks",
        ) {
            return;
        }
        let (left, right) = channel().unwrap();
        let file = fs::File::open("/proc/thread-self/status").unwrap();
        let before = open_fds().unwrap();
        scm_send(left.as_raw_fd(), file.as_raw_fd(), &[0; ANNOUNCEMENT + 1]).unwrap();
        assert!(scm_recv(right.as_raw_fd(), &mut [0; ANNOUNCEMENT]).is_err());
        assert_eq!(open_fds().unwrap(), before);
        message_send(left.as_raw_fd(), &[0; ACK + 1]).unwrap();
        assert!(message_recv(right.as_raw_fd(), &mut [0; ACK]).is_err());
        drop(left);
        assert!(message_send(right.as_raw_fd(), b"closed peer").is_err());
    }
    #[test]
    fn failed_scope_drops_only_its_owned_new_work_directory() {
        let path = std::env::temp_dir().join(format!(
            "mesh-joint-cleanup-{}-{}",
            std::process::id(),
            u64::from_be_bytes(bee_core::random().unwrap())
        ));
        fs::create_dir(&path).unwrap();
        {
            let _guard = WorkDirectory(Some(path.clone()));
            fs::write(path.join("journal"), b"owned").unwrap();
        }
        assert!(!path.exists());
    }
    #[test]
    fn concurrent_relay_and_inspector_session_sequence_works_in_normal_lab() {
        let mut nodes = crate::experiment::setup_hop(3, &[(0, 1), (1, 2)], false).unwrap();
        let ids = [nodes[0].id(), nodes[1].id(), nodes[2].id()];
        nodes[0]
            .begin_session(ids[2], crate::experiment::WALL, 0)
            .unwrap();
        nodes[0]
            .begin_session(ids[1], crate::experiment::WALL, 0)
            .unwrap();
        crate::experiment::pump(&mut nodes, 0).unwrap();
        assert!(nodes[0].session_epoch(ids[2]).is_some());
        assert!(nodes[2].session_epoch(ids[0]).is_some());
        assert!(nodes[0].session_epoch(ids[1]).is_some());
        assert!(nodes[1].session_epoch(ids[0]).is_some());
    }
}
