//! Fixture-only namespaces: the isolated kernel fixture's live facts and their re-checks.
//!
//! Every fixed topology in this crate lives under `isolated-kernel-fixture`. A production build
//! compiles none of it, so no caller of the permit loader can name one.
use super::*;
use bee_core::native::Fixture;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;

const NSFS_MAGIC: u64 = 0x6e73_6673;
// Linux UAPI linux/nsfs.h: _IO(0xb7, 1), not _IOR.
const NS_GET_USERNS: libc::c_ulong = 0xb701;
const ZERO_CAPS: &str = "0000000000000000";
const CAP_KEYS: [&str; 5] = ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"];

fn invalid(code: &'static str) -> Error {
    Error::Invalid(code)
}
fn read(path: &str, code: &'static str) -> Result<String> {
    let mut text = String::new();
    let mut file = std::fs::File::open(path).map_err(|_| invalid(code))?;
    std::io::Read::read_to_string(&mut file, &mut text).map_err(|_| invalid(code))?;
    Ok(text)
}
fn namespace(file: &std::fs::File, code: &'static str) -> Result<u64> {
    let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: a live fd and correctly sized writable statfs output, initialized on success.
    require(
        unsafe { libc::fstatfs(file.as_raw_fd(), info.as_mut_ptr()) } == 0,
        code,
    )?;
    let info = unsafe { info.assume_init() };
    let metadata = file.metadata().map_err(|_| invalid(code))?;
    require(
        info.f_type as u64 == NSFS_MAGIC && metadata.ino() != 0,
        code,
    )?;
    Ok(metadata.ino())
}
fn inode(name: &str) -> Result<u64> {
    let file = std::fs::File::open(format!("/proc/thread-self/ns/{name}"))
        .map_err(|_| invalid("NATIVE_FIXTURE_NAMESPACE"))?;
    namespace(&file, "NATIVE_FIXTURE_NAMESPACE")
}
/// Owning user namespace of the current net namespace, resolved by the kernel.
fn owner_userns() -> Result<u64> {
    let file = std::fs::File::open("/proc/thread-self/ns/net")
        .map_err(|_| invalid("NATIVE_FIXTURE_OWNER"))?;
    // SAFETY: the descriptor is a live netns reference; NS_GET_USERNS returns a new owned fd
    // or -1 and takes no pointer arguments.
    let owned = unsafe { libc::ioctl(file.as_raw_fd(), NS_GET_USERNS) };
    require(owned >= 0, "NATIVE_FIXTURE_OWNER")?;
    // SAFETY: a non-negative ioctl result is a freshly created descriptor owned by this scope.
    let owner = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(owned) });
    namespace(&owner, "NATIVE_FIXTURE_OWNER")
}
/// Exactly one identity mapping `0 <host_uid> 1`; the initial `0 0 4294967295` map fails.
/// The mapped host uid is a kernel fact, so no caller can pass a map of its own.
fn uid_map() -> Result<u32> {
    let map = read("/proc/thread-self/uid_map", "NATIVE_FIXTURE_UIDMAP")?;
    let mut lines = map.lines().filter(|line| !line.trim().is_empty());
    let line = lines.next().ok_or(invalid("NATIVE_FIXTURE_UIDMAP"))?;
    let fields: Vec<&str> = line.split_whitespace().collect();
    let host = fields
        .get(1)
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or(invalid("NATIVE_FIXTURE_UIDMAP"))?;
    require(
        lines.next().is_none()
            && fields.len() == 3
            && fields[0] == "0"
            && fields[2] == "1"
            && host != 0,
        "NATIVE_FIXTURE_UIDMAP",
    )?;
    Ok(host)
}
/// The Actor keeps no capability in any of the five sets and must not regain privileges.
fn unprivileged() -> Result<()> {
    let status = read("/proc/thread-self/status", "NATIVE_FIXTURE_ACTOR")?;
    for key in CAP_KEYS {
        let line = status
            .lines()
            .find(|line| line.starts_with(key))
            .ok_or(invalid("NATIVE_FIXTURE_ACTOR"))?;
        require(
            line[key.len()..].trim() == ZERO_CAPS,
            "NATIVE_FIXTURE_ACTOR",
        )?;
    }
    // SAFETY: PR_GET_NO_NEW_PRIVS takes no pointer arguments and does not modify state.
    require(
        unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } == 1,
        "NATIVE_FIXTURE_ACTOR",
    )?;
    // SAFETY: geteuid has no arguments and does not modify process state.
    require(unsafe { libc::geteuid() } == 0, "NATIVE_FIXTURE_ACTOR")
}
fn allowed_address(ip: IpAddr, discovery: bool, mapping: bool) -> bool {
    ip == IpAddr::V4(Ipv4Addr::LOCALHOST)
        || ip == IpAddr::V6(Ipv6Addr::LOCALHOST)
        || ((discovery || mapping)
            && matches!(ip, IpAddr::V4(v) if matches!(v.octets(), [11, 0, 0, 1..=3])))
        || (discovery && ip == IpAddr::V4(Ipv4Addr::new(10, 231, 0, 2)))
}
/// Only `lo` as the kernel reports it; the loopback flag and addresses are real facts.
fn check_interface(declared: &Interface, discovery: bool, mapping: bool) -> Result<()> {
    require(declared.name == "lo", "NATIVE_FIXTURE_INTERFACE")?;
    let actual = kernel(declared)?;
    check_interface_facts(declared, &actual, discovery, mapping)
}
fn check_interface_facts(
    declared: &Interface,
    actual: &Kernel,
    discovery: bool,
    mapping: bool,
) -> Result<()> {
    require(
        actual.ipv6_complete
            && actual.loopback
            && actual
                .addresses
                .iter()
                .all(|ip| allowed_address(*ip, discovery, mapping))
            && actual.index == declared.index
            && declared
                .addresses
                .iter()
                .all(|address| actual.addresses.contains(address)),
        "NATIVE_FIXTURE_INTERFACE",
    )
}
fn only_loopback() -> Result<()> {
    // SAFETY: if_nameindex returns a terminated owned interface-name table for this thread's netns.
    let names = unsafe { libc::if_nameindex() };
    require(!names.is_null(), "NATIVE_FIXTURE_INTERFACE_SET")?;
    struct Names(*mut libc::if_nameindex);
    impl Drop for Names {
        fn drop(&mut self) {
            // SAFETY: one successful if_nameindex allocation, freed exactly once.
            unsafe { libc::if_freenameindex(self.0) };
        }
    }
    let _names = Names(names);
    // SAFETY: the first entry exists; require it is a real interface before reading the sentinel.
    let first = unsafe { &*names };
    require(
        first.if_index != 0 && !first.if_name.is_null(),
        "NATIVE_FIXTURE_INTERFACE_SET",
    )?;
    // SAFETY: the kernel returns a NUL-terminated name and a sentinel after the first entry.
    require(
        unsafe { CStr::from_ptr(first.if_name) } == c"lo"
            && unsafe { (*names.add(1)).if_index } == 0,
        "NATIVE_FIXTURE_INTERFACE_SET",
    )
}
pub(super) fn facts(host_userns: u64, host_netns: u64) -> Result<Fixture> {
    let userns = inode("user")?;
    let netns = inode("net")?;
    require(
        host_userns != 0
            && host_netns != 0
            && userns != host_userns
            && netns != host_netns
            && owner_userns()? == userns,
        "NATIVE_FIXTURE_NAMESPACE",
    )?;
    let host_uid = uid_map()?;
    unprivileged()?;
    only_loopback()?;
    Ok(Fixture {
        host_uid,
        userns,
        netns,
        host_userns,
        host_netns,
    })
}
pub(super) fn check(native: &NativePermit, fixture: &Fixture) -> Result<()> {
    // Every check re-reads the same facts, so a later namespace, mapping or capability change
    // rejects instead of trusting the constructor-time snapshot.
    require(
        facts(fixture.host_userns, fixture.host_netns)? == *fixture,
        "NATIVE_FIXTURE_NAMESPACE",
    )?;
    let discovery = native.public_dht() || native.discovery_peers() || native.isolated_dht_role();
    let mesh = SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 1), 47817);
    let mapping = native.mapping_for_mesh(mesh).is_ok();
    for declared in native.interfaces() {
        check_interface(declared, discovery, mapping)?;
    }
    if discovery || mapping {
        super::discovery::routes::check()?;
    }
    Ok(())
}
#[cfg(test)]
#[test]
fn incomplete_ipv6_cannot_hide_an_unapproved_fixture_address() {
    let declared = Interface {
        name: "lo".into(),
        index: 1,
        addresses: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    };
    let mut actual = Kernel {
        index: 1,
        addresses: declared.addresses.iter().copied().collect(),
        physical: false,
        ipv6_complete: true,
        loopback: true,
    };
    assert!(check_interface_facts(&declared, &actual, false, false).is_ok());
    actual.addresses.insert("::2".parse().unwrap());
    assert!(check_interface_facts(&declared, &actual, false, false).is_err());
    actual.addresses.remove(&"::2".parse::<IpAddr>().unwrap());
    actual.ipv6_complete = false;
    assert!(check_interface_facts(&declared, &actual, false, false).is_err());
}

#[test]
fn observed_fixture_addresses_are_role_specific() {
    for (value, plain, mapping, discovery) in [
        ("127.0.0.1", true, true, true),
        ("::1", true, true, true),
        ("11.0.0.1", false, true, true),
        ("11.0.0.2", false, true, true),
        ("11.0.0.3", false, true, true),
        ("10.231.0.2", false, false, true),
        ("127.0.0.2", false, false, false),
        ("11.0.0.4", false, false, false),
        ("10.231.0.3", false, false, false),
        ("8.8.8.8", false, false, false),
        ("::2", false, false, false),
    ] {
        let ip = value.parse().unwrap();
        assert_eq!(allowed_address(ip, false, false), plain);
        assert_eq!(allowed_address(ip, false, true), mapping);
        assert_eq!(allowed_address(ip, true, false), discovery);
    }
}
#[cfg(test)]
#[test]
fn security_proc_paths_follow_the_executing_thread() {
    std::thread::spawn(|| {
        // SAFETY: identity queries have no pointer arguments or side effects.
        let tid = unsafe { libc::syscall(libc::SYS_gettid) };
        let stat = read("/proc/thread-self/stat", "NATIVE_FIXTURE_ACTOR").unwrap();
        assert_eq!(
            stat.split_whitespace()
                .next()
                .unwrap()
                .parse::<libc::c_long>()
                .unwrap(),
            tid
        );
        assert_ne!(tid, unsafe { libc::getpid() } as libc::c_long);
    })
    .join()
    .unwrap();
}
