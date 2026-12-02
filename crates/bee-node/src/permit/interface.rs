//! Live interface facts in the calling thread's network namespace.
use super::{Interface, Kernel, require};
use bee_core::{Error, Result};
use std::collections::BTreeSet;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

const LIMIT: usize = 64 * 1024;
const ADDRESSES: &str = "NATIVE_OS_ADDRESSES";

fn request(name: &str) -> libc::ifreq {
    // SAFETY: all-zero is a valid initial representation of Linux ifreq and its union.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, src) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *dst = src as libc::c_char;
    }
    request
}

fn index(fd: &OwnedFd, name: &str, expected: u32) -> Result<u32> {
    let mut req = request(name);
    // SAFETY: fd is live and req is a writable Linux ifreq with a terminated interface name.
    let result = unsafe { libc::ioctl(fd.as_raw_fd(), libc::SIOCGIFINDEX as _, &mut req) };
    require(result == 0, "NATIVE_OS_INDEX")?;
    // SAFETY: a successful SIOCGIFINDEX initializes the ifru_ifindex union member.
    let value = unsafe { req.ifr_ifru.ifru_ifindex };
    require(value > 0 && value as u32 == expected, "NATIVE_OS_INDEX")?;
    Ok(value as u32)
}

fn flags(fd: &OwnedFd, name: &str) -> Result<i32> {
    let mut req = request(name);
    // SAFETY: fd is live and req is a writable Linux ifreq with a terminated interface name.
    let result = unsafe { libc::ioctl(fd.as_raw_fd(), libc::SIOCGIFFLAGS as _, &mut req) };
    require(result == 0, ADDRESSES)?;
    // SAFETY: a successful SIOCGIFFLAGS initializes the ifru_flags union member.
    Ok(i32::from(unsafe { req.ifr_ifru.ifru_flags } as u16))
}

fn ifconf_size(needed: i32) -> Result<usize> {
    let step = std::mem::size_of::<libc::ifreq>();
    let needed = usize::try_from(needed).map_err(|_| Error::Invalid(ADDRESSES))?;
    require(needed % step == 0, ADDRESSES)?;
    let size = needed.checked_add(step).ok_or(Error::Invalid(ADDRESSES))?;
    require(size <= LIMIT, ADDRESSES)?;
    Ok(size)
}

fn ifconf_returned(returned: i32, capacity: usize) -> Result<usize> {
    let step = std::mem::size_of::<libc::ifreq>();
    let returned = usize::try_from(returned).map_err(|_| Error::Invalid(ADDRESSES))?;
    require(
        returned % step == 0
            && capacity
                .checked_sub(returned)
                .is_some_and(|left| left >= step),
        ADDRESSES,
    )?;
    Ok(returned / step)
}

fn entry_name(name: &[libc::c_char]) -> Result<Vec<u8>> {
    let end = name
        .iter()
        .position(|&c| c == 0)
        .ok_or(Error::Invalid(ADDRESSES))?;
    require(end != 0, ADDRESSES)?;
    Ok(name[..end].iter().map(|&c| c as u8).collect())
}

fn ipv4(fd: &OwnedFd, name: &str, addresses: &mut BTreeSet<IpAddr>) -> Result<()> {
    // SAFETY: all-zero is a valid ifconf with a null buffer for the Linux size query.
    let mut conf: libc::ifconf = unsafe { std::mem::zeroed() };
    // SAFETY: fd is live; conf is writable and its null buffer requests the required size.
    require(
        unsafe { libc::ioctl(fd.as_raw_fd(), libc::SIOCGIFCONF as _, &mut conf) } == 0,
        ADDRESSES,
    )?;
    let capacity = ifconf_size(conf.ifc_len)?;
    let step = std::mem::size_of::<libc::ifreq>();
    // SAFETY: all-zero is a valid initial Linux ifreq, including its union.
    let mut entries: Vec<libc::ifreq> = (0..capacity / step)
        .map(|_| unsafe { std::mem::zeroed() })
        .collect();
    conf.ifc_len = capacity as libc::c_int;
    conf.ifc_ifcu.ifcu_buf = entries.as_mut_ptr().cast();
    // SAFETY: conf points to capacity bytes of writable, aligned ifreq storage for this call.
    require(
        unsafe { libc::ioctl(fd.as_raw_fd(), libc::SIOCGIFCONF as _, &mut conf) } == 0,
        ADDRESSES,
    )?;
    let count = ifconf_returned(conf.ifc_len, capacity)?;
    for entry in &entries[..count] {
        let entry_name = entry_name(&entry.ifr_name)?;
        // SAFETY: SIOCGIFCONF fills the sockaddr member of each returned Linux ifreq.
        let addr = unsafe { entry.ifr_ifru.ifru_addr };
        require(i32::from(addr.sa_family) == libc::AF_INET, ADDRESSES)?;
        if entry_name == name.as_bytes() {
            let data = addr.sa_data;
            addresses.insert(IpAddr::V4(Ipv4Addr::new(
                data[2] as u8,
                data[3] as u8,
                data[4] as u8,
                data[5] as u8,
            )));
        }
    }
    Ok(())
}

fn hex_number(value: &[u8], max_digits: usize) -> Result<u32> {
    require(!value.is_empty() && value.len() <= max_digits, ADDRESSES)?;
    let mut out = 0u32;
    for &b in value {
        let digit = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return Err(Error::Invalid(ADDRESSES)),
        };
        out = out
            .checked_mul(16)
            .and_then(|v| v.checked_add(u32::from(digit)))
            .ok_or(Error::Invalid(ADDRESSES))?;
    }
    Ok(out)
}

fn parse_ipv6(
    bytes: &[u8],
    name: &str,
    index: u32,
    addresses: &mut BTreeSet<IpAddr>,
) -> Result<()> {
    require(
        bytes.len() <= LIMIT && (bytes.is_empty() || bytes.last() == Some(&b'\n')),
        ADDRESSES,
    )?;
    if bytes.is_empty() {
        return Ok(());
    }
    for line in bytes[..bytes.len() - 1].split(|&b| b == b'\n') {
        let fields: Vec<_> = line
            .split(|b| b.is_ascii_whitespace())
            .filter(|s| !s.is_empty())
            .collect();
        require(fields.len() == 6 && fields[0].len() == 32, ADDRESSES)?;
        let mut octets = [0u8; 16];
        for (out, pair) in octets.iter_mut().zip(fields[0].as_chunks::<2>().0) {
            *out = hex_number(pair, 2)? as u8;
        }
        let observed_index = hex_number(fields[1], 8)?;
        let prefix = hex_number(fields[2], 2)?;
        let scope = hex_number(fields[3], 2)?;
        let _flags = hex_number(fields[4], 8)?;
        require(
            observed_index != 0
                && prefix <= 128
                && scope <= 255
                && !fields[5].is_empty()
                && fields[5].len() <= 15
                && !fields[5].contains(&0),
            ADDRESSES,
        )?;
        if fields[5] == name.as_bytes() {
            require(observed_index == index, "NATIVE_OS_INDEX")?;
            addresses.insert(IpAddr::V6(Ipv6Addr::from(octets)));
        } else {
            require(observed_index != index, "NATIVE_OS_INDEX")?;
        }
    }
    Ok(())
}

fn read_ipv6(
    file: std::io::Result<impl Read>,
    name: &str,
    index: u32,
    addresses: &mut BTreeSet<IpAddr>,
) -> Result<bool> {
    let file = match file {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(Error::Invalid(ADDRESSES)),
    };
    let mut bytes = Vec::new();
    file.take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Invalid(ADDRESSES))?;
    parse_ipv6(&bytes, name, index, addresses)?;
    Ok(true)
}

pub(super) fn kernel(interface: &Interface) -> Result<Kernel> {
    require(
        !interface.name.is_empty()
            && interface.name != "."
            && interface.name != ".."
            && interface.name.len() <= 15
            && interface
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b)),
        "NATIVE_OS_NAME",
    )?;
    // SAFETY: socket takes no pointers and returns a new descriptor on success.
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    require(raw >= 0, ADDRESSES)?;
    // SAFETY: raw is a newly created descriptor transferred exactly once to OwnedFd.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let index = index(&fd, &interface.name, interface.index)?;
    let flags = flags(&fd, &interface.name)?;
    let mut addresses = BTreeSet::new();
    ipv4(&fd, &interface.name, &mut addresses)?;
    let ipv6_complete = read_ipv6(
        std::fs::File::open("/proc/thread-self/net/if_inet6"),
        &interface.name,
        index,
        &mut addresses,
    )?;
    #[cfg(not(feature = "isolated-kernel-fixture"))]
    let _ = ipv6_complete;
    let physical = flags & (libc::IFF_LOOPBACK | libc::IFF_POINTOPOINT) == 0
        && Path::new("/sys/class/net")
            .join(&interface.name)
            .join("device")
            .try_exists()
            .map_err(|_| Error::Invalid("NATIVE_OS_DEVICE"))?;
    self::index(&fd, &interface.name, interface.index)?;
    Ok(Kernel {
        index,
        addresses,
        physical,
        #[cfg(feature = "isolated-kernel-fixture")]
        ipv6_complete,
        #[cfg(feature = "isolated-kernel-fixture")]
        loopback: flags & libc::IFF_LOOPBACK != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_ipv6_is_unknown_and_other_read_errors_are_refused() {
        use std::io::{Cursor, ErrorKind};
        let mut addresses = BTreeSet::new();
        let missing: std::io::Result<Cursor<&[u8]>> =
            Err(std::io::Error::from(ErrorKind::NotFound));
        assert!(!read_ipv6(missing, "lo", 1, &mut addresses).unwrap());
        let denied: std::io::Result<Cursor<&[u8]>> =
            Err(std::io::Error::from(ErrorKind::PermissionDenied));
        assert!(read_ipv6(denied, "lo", 1, &mut addresses).is_err());
        assert!(read_ipv6(Ok(Cursor::new(&b""[..])), "lo", 1, &mut addresses).unwrap());
        assert!(
            read_ipv6(
                Ok(Cursor::new(vec![b'x'; LIMIT + 1])),
                "lo",
                1,
                &mut addresses
            )
            .is_err()
        );
    }

    #[test]
    fn ipv6_multiple_interfaces_and_duplicates() {
        let mut addresses = BTreeSet::from([IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]);
        let text = b"00000000000000000000000000000001 01 80 10 40 lo\nfe800000000000000000000000000001 02 40 20 20 eth0\n20010db8000000000000000000000001 02 40 00 00 eth0\n20010db8000000000000000000000001 02 40 00 00 eth0\n";
        parse_ipv6(text, "eth0", 2, &mut addresses).unwrap();
        assert_eq!(addresses.len(), 3);
        assert!(addresses.contains(&"fe80::1".parse().unwrap()));
        assert!(addresses.contains(&"2001:db8::1".parse().unwrap()));
        assert!(parse_ipv6(text, "eth0", 3, &mut BTreeSet::new()).is_err());
    }

    #[test]
    fn ipv6_unrelated_non_utf8_name_and_extra_addresses() {
        let mut addresses = BTreeSet::new();
        let text = b"00000000000000000000000000000001 01 80 10 40 \xffdev\n20010db8000000000000000000000001 02 40 00 40 eth0\n20010db8000000000000000000000002 02 40 00 20 eth0\n";
        parse_ipv6(text, "eth0", 2, &mut addresses).unwrap();
        assert_eq!(addresses.len(), 2);
        assert!(addresses.contains(&"2001:db8::1".parse().unwrap()));
        assert!(addresses.contains(&"2001:db8::2".parse().unwrap()));
        let wrong_index = b"00000000000000000000000000000001 02 80 10 40 \xffdev\n";
        assert!(parse_ipv6(wrong_index, "eth0", 2, &mut BTreeSet::new()).is_err());
    }

    #[test]
    fn ipv6_rejects_malformed_or_truncated() {
        for text in [
            "00000000000000000000000000000001 01 80 10 40 lo",
            "0000000000000000000000000000000z 01 80 10 40 lo\n",
            "00000000000000000000000000000001 01 81 10 40 lo\n",
            "00000000000000000000000000000001 000000001 80 10 40 lo\n",
            "00000000000000000000000000000001 01 80 10 40 lo extra\n",
            "\n",
        ] {
            assert!(parse_ipv6(text.as_bytes(), "lo", 1, &mut BTreeSet::new()).is_err());
        }
        assert!(parse_ipv6(&vec![b'x'; LIMIT + 1], "lo", 1, &mut BTreeSet::new()).is_err());
    }

    #[test]
    #[ignore = "requires a parent-provided isolated network namespace with configured loopback addresses"]
    fn isolated_namespace_matches_getifaddrs() {
        // SAFETY: the static interface name is NUL-terminated and valid for the call.
        let index = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
        assert_ne!(index, 0);
        let interface = Interface {
            name: "lo".into(),
            index,
            addresses: Vec::new(),
        };
        let actual = kernel(&interface).unwrap();
        let reference = super::super::kernel_reference(&interface).unwrap();
        assert_eq!(actual.index, reference.index);
        assert_eq!(actual.addresses, reference.addresses);
        assert_eq!(actual.physical, reference.physical);
        #[cfg(feature = "isolated-kernel-fixture")]
        assert_eq!(actual.loopback, reference.loopback);
    }

    #[test]
    #[ignore = "requires an owned user namespace with CAP_SYS_ADMIN and CAP_NET_ADMIN"]
    fn owned_live_changes_and_thread_namespace_match_the_reference() {
        use std::os::unix::fs::MetadataExt;
        use std::process::Command;

        std::thread::spawn(|| {
            let before = std::fs::metadata("/proc/thread-self/ns/net").unwrap().ino();
            // SAFETY: only this dedicated test thread changes its network namespace.
            assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
            assert_ne!(
                std::fs::metadata("/proc/thread-self/ns/net").unwrap().ino(),
                before
            );
            let ip = |args: &[&str]| {
                let result = Command::new("ip").args(args).output().unwrap();
                assert!(
                    result.status.success(),
                    "ip {args:?}: {}",
                    String::from_utf8_lossy(&result.stderr)
                );
            };
            let interface = |name: &str| {
                let name_c = std::ffi::CString::new(name).unwrap();
                // SAFETY: name_c is terminated and remains live for the query.
                let index = unsafe { libc::if_nametoindex(name_c.as_ptr()) };
                assert_ne!(index, 0);
                Interface {
                    name: name.into(),
                    index,
                    addresses: Vec::new(),
                }
            };
            let compare = |declared: &Interface| {
                let actual = kernel(declared).unwrap();
                let reference = super::super::kernel_reference(declared).unwrap();
                assert_eq!(actual.index, reference.index);
                assert_eq!(actual.addresses, reference.addresses);
                assert_eq!(actual.physical, reference.physical);
                #[cfg(feature = "isolated-kernel-fixture")]
                {
                    assert!(actual.ipv6_complete);
                    assert_eq!(actual.loopback, reference.loopback);
                }
                actual
            };
            ip(&["link", "set", "lo", "up"]);
            ip(&["link", "add", "probe0", "type", "dummy"]);
            ip(&["link", "set", "probe0", "up"]);
            ip(&["address", "add", "192.0.2.10/24", "dev", "probe0"]);
            ip(&[
                "address",
                "add",
                "192.0.2.11/24",
                "dev",
                "probe0",
                "label",
                "probe0:alias",
            ]);
            ip(&[
                "address",
                "add",
                "192.0.2.20/32",
                "peer",
                "192.0.2.21/32",
                "dev",
                "probe0",
            ]);
            ip(&[
                "-6",
                "address",
                "add",
                "2001:db8::10/64",
                "dev",
                "probe0",
                "nodad",
            ]);
            ip(&[
                "-6",
                "address",
                "add",
                "2001:db8::11/64",
                "dev",
                "probe0",
                "nodad",
                "preferred_lft",
                "0",
                "valid_lft",
                "3600",
            ]);
            ip(&["-6", "address", "add", "2001:db8::12/64", "dev", "probe0"]);
            ip(&[
                "-6",
                "address",
                "add",
                "2001:db8::21/128",
                "peer",
                "2001:db8::22/128",
                "dev",
                "probe0",
                "nodad",
            ]);
            let declared = interface("probe0");
            ip(&[
                "link", "add", "state0", "type", "veth", "peer", "name", "state1",
            ]);
            ip(&["-6", "address", "add", "2001:db8:1::40/64", "dev", "state0"]);
            ip(&[
                "-6",
                "address",
                "add",
                "2001:db8:1::20/64",
                "dev",
                "state0",
                "nodad",
                "preferred_lft",
                "0",
                "valid_lft",
                "3600",
            ]);
            let text = std::fs::read_to_string("/proc/thread-self/net/if_inet6").unwrap();
            for (address, required_flag) in [
                ("20010db8000100000000000000000040", 0x40),
                ("20010db8000100000000000000000020", 0x20),
            ] {
                let fields: Vec<_> = text
                    .lines()
                    .find(|line| line.starts_with(address))
                    .unwrap()
                    .split_whitespace()
                    .collect();
                assert_ne!(
                    u32::from_str_radix(fields[4], 16).unwrap() & required_flag,
                    0
                );
            }
            let states = compare(&interface("state0"));
            assert!(
                states
                    .addresses
                    .contains(&"2001:db8:1::40".parse().unwrap())
            );
            assert!(
                states
                    .addresses
                    .contains(&"2001:db8:1::20".parse().unwrap())
            );
            let actual = compare(&declared);
            assert!(
                !actual
                    .addresses
                    .contains(&"192.0.2.11".parse::<IpAddr>().unwrap())
            );
            assert!(actual.addresses.contains(&"192.0.2.20".parse().unwrap()));
            assert!(actual.addresses.contains(&"2001:db8::21".parse().unwrap()));
            let socket = std::net::UdpSocket::bind("192.0.2.10:0").unwrap();
            super::super::discovery::check_socket_namespace(&socket).unwrap();
            ip(&["address", "del", "192.0.2.10/24", "dev", "probe0"]);
            ip(&["-6", "address", "del", "2001:db8::10/64", "dev", "probe0"]);
            let after = compare(&declared);
            assert!(
                !after
                    .addresses
                    .contains(&"192.0.2.10".parse::<IpAddr>().unwrap())
            );
            assert!(
                !after
                    .addresses
                    .contains(&"2001:db8::10".parse::<IpAddr>().unwrap())
            );
            assert!(
                kernel(&Interface {
                    index: declared.index + 1,
                    ..declared.clone()
                })
                .is_err()
            );
            ip(&["tuntap", "add", "dev", "tpoint0", "mode", "tun"]);
            ip(&[
                "address",
                "add",
                "198.51.100.1",
                "peer",
                "198.51.100.2",
                "dev",
                "tpoint0",
            ]);
            let point = compare(&interface("tpoint0"));
            assert!(!point.physical);
            ip(&["link", "del", "tpoint0"]);
            ip(&["link", "del", "probe0"]);
            assert!(kernel(&declared).is_err());
            ip(&["link", "add", "probe0", "type", "dummy"]);
            let replacement = interface("probe0");
            assert_ne!(replacement.index, declared.index);
            assert!(kernel(&declared).is_err());

            // SAFETY: a second private namespace belongs only to this test thread.
            assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
            ip(&["link", "add", "probe0", "type", "dummy"]);
            ip(&["address", "add", "203.0.113.7/24", "dev", "probe0"]);
            let other = compare(&interface("probe0"));
            assert!(other.addresses.contains(&"203.0.113.7".parse().unwrap()));
            assert!(
                !other
                    .addresses
                    .contains(&"192.0.2.20".parse::<IpAddr>().unwrap())
            );
            assert!(super::super::discovery::check_socket_namespace(&socket).is_err());
        })
        .join()
        .unwrap();
    }

    #[test]
    fn ifconf_lengths_and_names_are_checked() {
        let step = std::mem::size_of::<libc::ifreq>();
        assert_eq!(ifconf_size(0).unwrap(), step);
        assert!(ifconf_size(-1).is_err());
        assert!(ifconf_size(1).is_err());
        assert!(ifconf_size(LIMIT as i32).is_err());
        assert_eq!(ifconf_returned(step as i32, 2 * step).unwrap(), 1);
        assert!(ifconf_returned((2 * step) as i32, 2 * step).is_err());
        assert!(ifconf_returned(1, 2 * step).is_err());
        let mut req = request("eth0");
        assert_eq!(entry_name(&req.ifr_name).unwrap(), b"eth0");
        req.ifr_name.fill(b'x' as libc::c_char);
        assert!(entry_name(&req.ifr_name).is_err());
    }
}
