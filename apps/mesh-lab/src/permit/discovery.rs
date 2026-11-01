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
