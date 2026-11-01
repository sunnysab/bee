//! Socket network-namespace checks; this does not authorize any socket I/O.
use mesh_core::{Error, Result};
use std::net::UdpSocket;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

const ERROR: &str = "NATIVE_SOCKET_NAMESPACE";

fn unbound_socket() -> Result<OwnedFd> {
    // SAFETY: socket has no pointer arguments and returns a fresh descriptor on success.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(Error::Invalid(ERROR));
    }
    // SAFETY: fd is a freshly created descriptor owned by this scope.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn valid_cookie(cookie: u64, len: libc::socklen_t) -> Result<u64> {
    if len as usize != std::mem::size_of::<u64>() || cookie == 0 {
        return Err(Error::Invalid(ERROR));
    }
    Ok(cookie)
}

fn cookie(fd: BorrowedFd<'_>) -> Result<u64> {
    let mut value = 0u64;
    let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
    // SAFETY: fd is borrowed for the call; value and len are valid writable buffers of the
    // advertised size, and getsockopt does not retain either pointer.
    let result = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NETNS_COOKIE,
            (&mut value as *mut u64).cast(),
            &mut len,
        )
    };
    if result != 0 {
        return Err(Error::Invalid(ERROR));
    }
    valid_cookie(value, len)
}

fn same_cookie(actual: u64, expected: u64) -> Result<()> {
    if actual == 0 || expected == 0 || actual != expected {
        return Err(Error::Invalid(ERROR));
    }
    Ok(())
}

pub(super) fn check_socket_namespace(socket: &UdpSocket) -> Result<()> {
    let reference = unbound_socket()?;
    same_cookie(cookie(socket.as_fd())?, cookie(reference.as_fd())?)
}

#[cfg(feature = "isolated-kernel-fixture")]
pub(super) mod routes {
    use super::*;
    use std::collections::BTreeSet;
    use std::time::{Duration, Instant};

    const ERROR: &str = "NATIVE_FIXTURE_ROUTES";
    const LIMIT: usize = 64 * 1024;
    const MAX_MESSAGES: usize = 128;
    const NEW_ROUTE: u16 = 24;
    const GET_ROUTE: u16 = 26;
    const NEW_RULE: u16 = 32;
    const GET_RULE: u16 = 34;

    fn bad<T>() -> Result<T> {
        Err(Error::Invalid(ERROR))
    }
    fn word(bytes: &[u8]) -> Result<u32> {
        let bytes: [u8; 4] = bytes.try_into().map_err(|_| Error::Invalid(ERROR))?;
        Ok(u32::from_ne_bytes(bytes))
    }
    fn half(bytes: &[u8]) -> Result<u16> {
        let bytes: [u8; 2] = bytes.try_into().map_err(|_| Error::Invalid(ERROR))?;
        Ok(u16::from_ne_bytes(bytes))
    }
    fn aligned(length: usize) -> Result<usize> {
        length
            .checked_add(3)
            .map(|n| n & !3)
            .ok_or(Error::Invalid(ERROR))
    }
    fn attributes(mut bytes: &[u8]) -> Result<Vec<(u16, &[u8])>> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        while !bytes.is_empty() {
            if bytes.len() < 4 {
                return bad();
            }
            let len = half(&bytes[..2])? as usize;
            let kind = half(&bytes[2..4])?;
            let padded = aligned(len)?;
            if len < 4
                || padded > bytes.len()
                || !seen.insert(kind)
                || bytes[len..padded].iter().any(|byte| *byte != 0)
            {
                return bad();
            }
            out.push((kind, &bytes[4..len]));
            bytes = &bytes[padded..];
        }
        Ok(out)
    }
    fn rule(bytes: &[u8], family: u8) -> Result<(u32, u32)> {
        if bytes.len() < 12
            || bytes[0] != family
            || bytes[1..4] != [0, 0, 0]
            || bytes[5..8] != [0, 0, 1]
            || word(&bytes[8..12])? != 0
        {
            return bad();
        }
        let header_table = u32::from(bytes[4]);
        let mut table = header_table;
        let mut priority = 0;
        for (kind, value) in attributes(&bytes[12..])? {
            match kind {
                6 => priority = word(value)?,
                14 if word(value)? == u32::MAX => {}
                15 => {
                    table = word(value)?;
                    if table != header_table {
                        return bad();
                    }
                }
                21 if value == [2] => {}
                _ => return bad(),
            }
        }
        if !matches!((priority, table), (0, 255) | (32766, 254) | (32767, 253))
            || (family == libc::AF_INET6 as u8 && priority == 32767)
        {
            return bad();
        }
        Ok((priority, table))
    }
    fn route(bytes: &[u8], family: u8, lo: u32) -> Result<(u8, u8, Vec<u8>)> {
        if bytes.len() < 12
            || bytes[0] != family
            || bytes[2] != 0
            || bytes[3] != 0
            || bytes[4] != 255
            || bytes[5] != 2
            || word(&bytes[8..12])? != 0
        {
            return bad();
        }
        let prefix = bytes[1];
        let scope = bytes[6];
        let kind = bytes[7];
        let mut dst = None;
        let mut oif = None;
        for (attr, value) in attributes(&bytes[12..])? {
            match attr {
                1 => dst = Some(value),
                4 => oif = Some(word(value)?),
                7 if family == libc::AF_INET as u8
                    && matches!(value, [127, 0, 0, 1] | [11, 0, 0, 1..=3] | [10, 231, 0, 2]) => {}
                7 if family == libc::AF_INET6 as u8
                    && value == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1] => {}
                6 if word(value)? == 0 => {}
                12 if value.len() == 32 => {}
                15 if word(value)? == 255 => {}
                20 if value == [0] => {}
                _ => return bad(),
            }
        }
        if oif != Some(lo) || lo == 0 {
            return bad();
        }
        let dst = dst.ok_or(Error::Invalid(ERROR))?;
        let allowed = if family == libc::AF_INET as u8 {
            (kind == 2
                && scope == 254
                && ((prefix == 8 && dst == [127, 0, 0, 0])
                    || (prefix == 32
                        && matches!(dst, [127, 0, 0, 1] | [11, 0, 0, 1..=3] | [10, 231, 0, 2]))))
                || (kind == 3 && scope == 253 && prefix == 32 && dst == [127, 255, 255, 255])
        } else {
            kind == 2
                && matches!(scope, 0 | 254)
                && prefix == 128
                && dst == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        };
        if !allowed {
            return bad();
        }
        Ok((kind, prefix, dst.to_vec()))
    }

    struct DumpBudget {
        deadline: Instant,
        bytes: usize,
        messages: usize,
    }

    fn dump(
        fd: BorrowedFd<'_>,
        family: u8,
        rules: bool,
        seq: u32,
        lo: u32,
        budget: &mut DumpBudget,
    ) -> Result<()> {
        let mut request = [0u8; 28];
        request[..4].copy_from_slice(&28u32.to_ne_bytes());
        request[4..6].copy_from_slice(&(if rules { GET_RULE } else { GET_ROUTE }).to_ne_bytes());
        request[6..8].copy_from_slice(&0x301u16.to_ne_bytes());
        request[8..12].copy_from_slice(&seq.to_ne_bytes());
        request[16] = family;
        // SAFETY: zero is a valid initial representation of sockaddr_nl; fields are set below.
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: request and kernel address are valid for their advertised lengths; sendto
        // copies them without retaining pointers, and fd remains borrowed throughout the call.
        let sent = unsafe {
            libc::sendto(
                fd.as_raw_fd(),
                request.as_ptr().cast(),
                request.len(),
                0,
                (&kernel as *const libc::sockaddr_nl).cast(),
                std::mem::size_of_val(&kernel) as libc::socklen_t,
            )
        };
        if sent != request.len() as isize {
            return bad();
        }
        let mut seen_rules = BTreeSet::new();
        let mut seen_routes = BTreeSet::new();
        let mut buffer = [0u8; LIMIT];
        loop {
            let remaining = budget
                .deadline
                .checked_duration_since(Instant::now())
                .ok_or(Error::Invalid(ERROR))?;
            if remaining.is_zero() {
                return bad();
            }
            let millis = remaining.as_millis().min(i32::MAX as u128) as i32;
            if millis == 0 {
                return bad();
            }
            let mut pollfd = libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: pollfd points to one writable pollfd and fd is valid for this call.
            if unsafe { libc::poll(&mut pollfd, 1, millis) } != 1 || pollfd.revents != libc::POLLIN
            {
                return bad();
            }
            // SAFETY: zero is a valid initial representation of sockaddr_nl and msghdr.
            let mut sender: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            let mut iov = libc::iovec {
                iov_base: buffer.as_mut_ptr().cast(),
                iov_len: buffer.len(),
            };
            // SAFETY: zero is a valid initial representation of msghdr; all used fields follow.
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_name = (&mut sender as *mut libc::sockaddr_nl).cast();
            msg.msg_namelen = std::mem::size_of_val(&sender) as libc::socklen_t;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            // SAFETY: all output buffers are writable and sized as advertised; fd remains live.
            let received = unsafe { libc::recvmsg(fd.as_raw_fd(), &mut msg, libc::MSG_TRUNC) };
            if received <= 0
                || msg.msg_flags & libc::MSG_TRUNC != 0
                || msg.msg_namelen as usize != std::mem::size_of_val(&sender)
                || sender.nl_family != libc::AF_NETLINK as libc::sa_family_t
                || sender.nl_pid != 0
                || sender.nl_groups != 0
            {
                return bad();
            }
            let received = received as usize;
            budget.bytes = budget
                .bytes
                .checked_add(received)
                .ok_or(Error::Invalid(ERROR))?;
            if budget.bytes > LIMIT || received > buffer.len() || Instant::now() >= budget.deadline
            {
                return bad();
            }
            let mut bytes = &buffer[..received];
            while !bytes.is_empty() {
                budget.messages += 1;
                if budget.messages > MAX_MESSAGES || bytes.len() < 16 {
                    return bad();
                }
                let len = word(&bytes[..4])? as usize;
                let padded = aligned(len)?;
                if len < 16
                    || padded > bytes.len()
                    || bytes[len..padded].iter().any(|v| *v != 0)
                    || word(&bytes[8..12])? != seq
                    || half(&bytes[6..8])? & !2 != 0
                {
                    return bad();
                }
                let kind = half(&bytes[4..6])?;
                let body = &bytes[16..len];
                if kind == 3 {
                    if padded != bytes.len()
                        || !(body.is_empty() || (body.len() == 4 && word(body)? == 0))
                    {
                        return bad();
                    }
                    let expected: BTreeSet<_> = if family == libc::AF_INET as u8 {
                        [(0, 255), (32766, 254), (32767, 253)].into_iter().collect()
                    } else {
                        [(0, 255), (32766, 254)].into_iter().collect()
                    };
                    if rules && seen_rules != expected {
                        return bad();
                    }
                    return Ok(());
                }
                if rules && kind == NEW_RULE {
                    if !seen_rules.insert(rule(body, family)?) {
                        return bad();
                    }
                } else if !rules && kind == NEW_ROUTE {
                    if !seen_routes.insert(route(body, family, lo)?) {
                        return bad();
                    }
                } else {
                    return bad();
                }
                bytes = &bytes[padded..];
            }
        }
    }

    pub(crate) fn check() -> Result<()> {
        let mut budget = DumpBudget {
            deadline: Instant::now()
                .checked_add(Duration::from_secs(1))
                .ok_or(Error::Invalid(ERROR))?,
            bytes: 0,
            messages: 0,
        };
        // SAFETY: if_nametoindex reads a static NUL-terminated interface name.
        let lo = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
        if lo == 0 {
            return bad();
        }
        // SAFETY: socket has no pointer arguments and returns a fresh descriptor on success.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return bad();
        }
        // SAFETY: fd is a freshly created descriptor, transferred to OwnedFd exactly once.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        for (seq, (family, rules)) in [
            (libc::AF_INET as u8, true),
            (libc::AF_INET6 as u8, true),
            (libc::AF_INET as u8, false),
            (libc::AF_INET6 as u8, false),
        ]
        .into_iter()
        .enumerate()
        {
            dump(fd.as_fd(), family, rules, seq as u32 + 1, lo, &mut budget)?;
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn attr(message: &mut Vec<u8>, kind: u16, value: &[u8]) {
            let len = value.len() + 4;
            message.extend_from_slice(&(len as u16).to_ne_bytes());
            message.extend_from_slice(&kind.to_ne_bytes());
            message.extend_from_slice(value);
            message.resize((message.len() + 3) & !3, 0);
        }
        fn rule_message() -> Vec<u8> {
            let mut value = vec![libc::AF_INET as u8, 0, 0, 0, 254, 0, 0, 1, 0, 0, 0, 0];
            attr(&mut value, 6, &32766u32.to_ne_bytes());
            attr(&mut value, 15, &254u32.to_ne_bytes());
            value
        }
        fn route_message() -> Vec<u8> {
            let mut value = vec![libc::AF_INET as u8, 32, 0, 0, 255, 2, 254, 2, 0, 0, 0, 0];
            attr(&mut value, 1, &[11, 0, 0, 1]);
            attr(&mut value, 4, &1u32.to_ne_bytes());
            value
        }
        #[test]
        fn canonical_rule_and_route_parser_rejects_extra_routing_semantics() {
            let family = libc::AF_INET as u8;
            let rule_ok = rule_message();
            assert_eq!(rule(&rule_ok, family).unwrap(), (32766, 254));
            let mut default_suppression = rule_ok.clone();
            attr(&mut default_suppression, 14, &u32::MAX.to_ne_bytes());
            assert_eq!(rule(&default_suppression, family).unwrap(), (32766, 254));
            for value in [0u32, 32] {
                let mut suppressed = rule_ok.clone();
                attr(&mut suppressed, 14, &value.to_ne_bytes());
                assert!(rule(&suppressed, family).is_err());
            }
            let mut malformed_suppression = rule_ok.clone();
            attr(&mut malformed_suppression, 14, &[0xff; 3]);
            assert!(rule(&malformed_suppression, family).is_err());
            let mut local = vec![family, 0, 0, 0, 255, 0, 0, 1, 0, 0, 0, 0];
            assert_eq!(rule(&local, family).unwrap(), (0, 255));
            attr(&mut local, 10, &1u32.to_ne_bytes());
            assert!(rule(&local, family).is_err());
            for (kind, data) in [(6, 7u32), (15, 253u32)] {
                let mut bad = vec![family, 0, 0, 0, 254, 0, 0, 1, 0, 0, 0, 0];
                attr(&mut bad, kind, &data.to_ne_bytes());
                assert!(rule(&bad, family).is_err());
            }
            assert!(rule(&rule_ok[..rule_ok.len() - 1], family).is_err());
            let route_ok = route_message();
            assert!(route(&route_ok, family, 1).is_ok());
            assert!(route(&route_ok, family, 2).is_err());
            for kind in [5, 9, 22, 30] {
                let mut bad = route_ok.clone();
                attr(&mut bad, kind, &1u32.to_ne_bytes());
                assert!(route(&bad, family, 1).is_err());
            }
            let mut bad = route_ok.clone();
            bad[1] = 24;
            assert!(route(&bad, family, 1).is_err());
            assert!(route(&route_ok[..route_ok.len() - 1], family, 1).is_err());
            let mut other_table = route_ok.clone();
            other_table[4] = 254;
            assert!(route(&other_table, family, 1).is_err());
            let family6 = libc::AF_INET6 as u8;
            let mut route6 = vec![family6, 128, 0, 0, 255, 2, 0, 2, 0, 0, 0, 0];
            attr(
                &mut route6,
                1,
                &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            );
            attr(&mut route6, 4, &1u32.to_ne_bytes());
            attr(&mut route6, 6, &0u32.to_ne_bytes());
            attr(&mut route6, 20, &[0]);
            assert!(route(&route6, family6, 1).is_ok());
            route6[1] = 64;
            assert!(route(&route6, family6, 1).is_err());
        }

        fn assert_owned_loopback_namespace() {
            let map = std::fs::read_to_string("/proc/thread-self/uid_map").unwrap();
            let lines: Vec<_> = map.lines().collect();
            assert_eq!(lines.len(), 1);
            let fields: Vec<_> = lines[0].split_whitespace().collect();
            assert_eq!(fields.len(), 3);
            assert_eq!(fields[0], "0");
            assert_ne!(fields[1].parse::<u32>().unwrap(), 0);
            assert_eq!(fields[2], "1");
            // SAFETY: if_nameindex returns an owned sentinel-terminated interface table.
            let names = unsafe { libc::if_nameindex() };
            assert!(!names.is_null());
            // SAFETY: the returned table has a first entry and terminating sentinel.
            let only_lo = unsafe {
                !(*names).if_name.is_null()
                    && std::ffi::CStr::from_ptr((*names).if_name) == c"lo"
                    && (*names.add(1)).if_index == 0
            };
            // SAFETY: names is the original successful allocation and is freed once.
            unsafe { libc::if_freenameindex(names) };
            assert!(only_lo);
        }

        #[test]
        #[ignore = "requires an owned user and network namespace with only loopback and canonical routes"]
        fn owned_namespace_kernel_routes_are_accepted() {
            assert_owned_loopback_namespace();
            check().unwrap();
        }

        #[test]
        #[ignore = "requires an owned user and network namespace with only loopback and unexpected routing"]
        fn owned_namespace_unexpected_routing_is_rejected() {
            assert_owned_loopback_namespace();
            assert!(matches!(
                check(),
                Err(Error::Invalid("NATIVE_FIXTURE_ROUTES"))
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires an owned user namespace with a single UID mapping and CAP_SYS_ADMIN"]
    fn inherited_socket_from_different_network_namespace_is_rejected() {
        let map = std::fs::read_to_string("/proc/thread-self/uid_map").unwrap();
        let lines: Vec<_> = map.lines().collect();
        assert_eq!(lines.len(), 1);
        let fields: Vec<_> = lines[0].split_whitespace().collect();
        assert_eq!(fields.len(), 3);
        assert_eq!(fields[0], "0");
        assert_ne!(fields[1].parse::<u32>().unwrap(), 0);
        assert_eq!(fields[2], "1");

        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        assert!(UdpSocket::bind(address).is_err());
        check_socket_namespace(&socket).unwrap();
        let original_cookie = cookie(socket.as_fd()).unwrap();
        std::thread::spawn(move || {
            // SAFETY: unshare takes only flags; this dedicated thread exits without restoring ns.
            assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
            let reference = unbound_socket().unwrap();
            let current_cookie = cookie(reference.as_fd()).unwrap();
            assert_ne!(original_cookie, current_cookie);
            assert_eq!(cookie(socket.as_fd()).unwrap(), original_cookie);
            assert!(check_socket_namespace(&socket).is_err());
            assert_eq!(socket.local_addr().unwrap(), address);
        })
        .join()
        .unwrap();
        let _rebound = UdpSocket::bind(address).unwrap();
    }

    #[test]
    fn current_namespace_socket_and_cookie_validation() {
        let socket = UdpSocket::from(unbound_socket().unwrap());
        check_socket_namespace(&socket).unwrap();
        assert!(socket.local_addr().is_ok());
        let value = cookie(socket.as_fd()).unwrap();
        assert!(same_cookie(value, value).is_ok());
        assert!(same_cookie(value, value ^ 1).is_err());
        assert!(same_cookie(0, value).is_err());
        assert!(valid_cookie(value, 0).is_err());
        assert!(valid_cookie(value, (std::mem::size_of::<u64>() + 1) as libc::socklen_t).is_err());
        assert!(valid_cookie(0, std::mem::size_of::<u64>() as libc::socklen_t).is_err());
    }
}
