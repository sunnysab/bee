//! Explicit local administrator workflow; the only interchange is public signed bytes.
use super::{Context, IssueConfig, MAX_BUNDLE, REQUEST_LEN, Session};
use bee_core::{Error, Result, membership::Ticket};
use serde::Deserialize;
use std::{
    path::{Path, PathBuf},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Anchors {
    network: [u8; 32],
    governance_public: [u8; 32],
    epoch: u64,
    realm: [u8; 16],
    old_node: [u8; 32],
    authorities: Vec<[u8; 32]>,
}
impl From<Anchors> for Context {
    fn from(a: Anchors) -> Self {
        Self {
            network: a.network,
            governance_public: a.governance_public,
            epoch: a.epoch,
            realm: a.realm,
            old_node: a.old_node,
            authorities: a.authorities,
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BeginConfig {
    anchors: Anchors,
    target: PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssuerConfig {
    anchors: Anchors,
    state_file: PathBuf,
    owner: [u8; 32],
    governance_identity_file: PathBuf,
    ticket_file: PathBuf,
    request_file: PathBuf,
}
fn bad() -> Error {
    Error::Invalid("REJOIN_BAD_PROOF")
}
fn wall() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| bad())?
        .as_secs())
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn unhex(bytes: &[u8], max: usize) -> Result<Vec<u8>> {
    if bytes.len() > max * 2 || !bytes.len().is_multiple_of(2) {
        return Err(bad());
    }
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| {
            let digit = |c: u8| match c {
                b'0'..=b'9' => Ok(c - b'0'),
                b'a'..=b'f' => Ok(c - b'a' + 10),
                _ => Err(bad()),
            };
            Ok(digit(b[0])? * 16 + digit(b[1])?)
        })
        .collect()
}
struct DescriptorFlags {
    fd: i32,
    original: i32,
}
impl Drop for DescriptorFlags {
    fn drop(&mut self) {
        // SAFETY: restore the status flags of the caller-owned descriptor; never close it.
        unsafe {
            libc::fcntl(self.fd, libc::F_SETFL, self.original);
        }
    }
}
fn write_until(fd: i32, mut bytes: &[u8], deadline: Instant) -> Result<()> {
    // SAFETY: fcntl reads/modifies status flags and does not retain any pointer.
    let original = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if original < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let _restore = DescriptorFlags { fd, original };
    // SAFETY: fd is a caller-owned descriptor. O_NONBLOCK bounds writes to full pipes.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, original | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    while !bytes.is_empty() {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(Error::Invalid("REJOIN_SESSION_EXPIRED"))?;
        // SAFETY: bytes is a live readable buffer of the supplied length.
        let count = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if count > 0 {
            bytes = &bytes[count as usize..];
            continue;
        }
        if count == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into());
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if error.kind() != std::io::ErrorKind::WouldBlock {
            return Err(error.into());
        }
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: poll points to one initialized pollfd for this call.
        let result = unsafe {
            libc::poll(
                &mut poll,
                1,
                remaining.as_millis().clamp(1, i32::MAX as u128) as i32,
            )
        };
        if result < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
                return Err(error.into());
            }
        }
    }
    Ok(())
}
fn output(bytes: &[u8], deadline: Instant) -> Result<()> {
    let mut line = hex(bytes).into_bytes();
    line.push(b'\n');
    write_until(libc::STDOUT_FILENO, &line, deadline)
}

/// Read exactly one bounded hexadecimal line, with the live session's real deadline.
fn receive(deadline: Instant) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(Error::Invalid("REJOIN_SESSION_EXPIRED"))?;
        let mut fd = libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: fd points to one initialized pollfd for the duration of this call.
        let ready = unsafe {
            libc::poll(
                &mut fd,
                1,
                remaining.as_millis().min(i32::MAX as u128) as i32,
            )
        };
        if ready < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error.into());
        }
        if ready == 0 {
            return Err(Error::Invalid("REJOIN_SESSION_EXPIRED"));
        }
        let mut chunk = [0u8; 4096];
        // SAFETY: chunk is a writable buffer of exactly the supplied length.
        let count =
            unsafe { libc::read(libc::STDIN_FILENO, chunk.as_mut_ptr().cast(), chunk.len()) };
        if count < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error.into());
        }
        if count == 0 {
            return Err(bad());
        }
        let chunk = &chunk[..count as usize];
        if bytes.len() + chunk.len() > MAX_BUNDLE * 2 + 1 {
            return Err(bad());
        }
        if let Some(end) = chunk.iter().position(|b| *b == b'\n') {
            if end + 1 != chunk.len() {
                return Err(bad());
            }
            bytes.extend(&chunk[..end]);
            return unhex(&bytes, MAX_BUNDLE);
        }
        bytes.extend(chunk);
    }
}

/// Run a one-shot CLI exchange, bounding both public output and error diagnostics.
pub fn run(config: &Path, issuer: bool) -> Result<()> {
    let deadline = Instant::now() + super::SESSION_LIMIT;
    let result = if issuer {
        issue(config, deadline)
    } else {
        begin(config, deadline)
    };
    if let Err(error) = &result {
        let line = format!("REJOIN_FAILED: {error}\n");
        let _ = write_until(libc::STDERR_FILENO, line.as_bytes(), deadline);
    }
    result
}

/// Print MRQ1 as one hex line, accept one MRB1 line, and publish only a complete new state.
fn begin(config: &Path, deadline: Instant) -> Result<()> {
    let cfg: BeginConfig =
        crate::toml_config::deserialize(&crate::service::runtime::protected(config, 65536)?)
            .map_err(|_| bad())?;
    let session = Session::begin(cfg.anchors.into())?;
    output(session.request(), deadline)?;
    let bundle = receive(deadline)?;
    session.complete(&bundle, wall()?, &cfg.target)?;
    Ok(())
}

/// Issue once from the administrator-selected current store. Never accepts a supplied snapshot.
fn issue(config: &Path, deadline: Instant) -> Result<()> {
    let cfg: IssuerConfig =
        crate::toml_config::deserialize(&crate::service::runtime::protected(config, 65536)?)
            .map_err(|_| bad())?;
    let request_hex = crate::service::runtime::protected(&cfg.request_file, REQUEST_LEN * 2 + 1)?;
    let request = unhex(
        request_hex.strip_suffix(b"\n").unwrap_or(&request_hex),
        REQUEST_LEN,
    )?;
    let governance = crate::identity::load(&cfg.governance_identity_file)?;
    let ticket = Ticket::decode(&crate::service::runtime::protected(&cfg.ticket_file, 189)?)?;
    let bundle = super::issue(
        &request,
        ticket,
        IssueConfig {
            state_file: cfg.state_file,
            owner: cfg.owner,
            context: cfg.anchors.into(),
        },
        &governance,
        wall()?,
    )?;
    output(&bundle, deadline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Write,
        os::fd::{AsRawFd, FromRawFd},
        time::Duration,
    };

    #[test]
    fn production_session_limit_is_sixty_seconds() {
        assert_eq!(super::super::SESSION_LIMIT, Duration::from_secs(60));
    }

    #[test]
    fn a_full_owned_output_pipe_expires_at_the_supplied_deadline() {
        assert_full_pipe_expires_after(Duration::from_millis(25));
    }

    fn assert_full_pipe_expires_after(wait: Duration) {
        let mut fds = [-1; 2];
        // SAFETY: fds has exactly two writable descriptor slots.
        assert_eq!(
            unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) },
            0
        );
        // SAFETY: pipe2 just returned ownership of two distinct valid descriptors.
        let (_reader, mut writer) = unsafe {
            (
                std::fs::File::from_raw_fd(fds[0]),
                std::fs::File::from_raw_fd(fds[1]),
            )
        };
        loop {
            match writer.write(&[0; 4096]) {
                Ok(count) => assert!(count > 0),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("fill owned pipe: {e}"),
            }
        }
        let started = Instant::now();
        let result = write_until(writer.as_raw_fd(), b"public request\n", started + wait);
        assert!(matches!(
            result,
            Err(Error::Invalid("REJOIN_SESSION_EXPIRED"))
        ));
        assert!(started.elapsed() >= wait);
    }
}
