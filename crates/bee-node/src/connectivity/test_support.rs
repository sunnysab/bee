//! Building blocks for the owned Native harness cases, not a source of fixture authority.
//!
//! Each case still chooses its roles, addresses, limits and clock. Permit issuance always goes
//! through the real isolated-fixture constructor, including its build and namespace checks.

use crate::{Node, permit::HostPermit};
use bee_core::{
    Error, NetworkId, Result,
    identity::Identity,
    membership::{Ticket, TicketClaims},
    native::{Endpoint, Group, Host, HostBinding, Interface, Listener, Protocol, Source, Spec},
};
use mainline::Dht;
use std::{
    net::{IpAddr, SocketAddr, SocketAddrV4},
    time::{Duration, Instant},
};
#[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
use std::{
    net::{ToSocketAddrs, UdpSocket},
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) struct PermitAnchors {
    host_userns: u64,
    host_netns: u64,
}

impl PermitAnchors {
    pub(super) fn from_env(error: &'static str) -> Result<Self> {
        let read = |name| {
            std::env::var(name)
                .ok()
                .and_then(|value| value.parse().ok())
                .filter(|value| *value != 0)
                .ok_or(Error::Invalid(error))
        };
        Ok(Self {
            host_userns: read("BEE_NATIVE_HOST_USERNS")?,
            host_netns: read("BEE_NATIVE_HOST_NETNS")?,
        })
    }

    pub(super) fn authorize(&self, spec: &Spec) -> Result<HostPermit> {
        HostPermit::isolated_fixture(spec.clone(), spec, self.host_userns, self.host_netns)
    }
}

pub(super) fn identities() -> Result<[Identity; 3]> {
    Ok([
        Identity::generate()?,
        Identity::generate()?,
        Identity::generate()?,
    ])
}

pub(super) fn hosts(ids: &[Identity; 3]) -> Vec<HostBinding> {
    ids.iter()
        .zip(["local", "work", "archlinux30"])
        .map(|(id, host)| HostBinding {
            host: Host::new(host).unwrap(),
            public_key: id.public(),
            group: Group::new("local").unwrap(),
        })
        .collect()
}

pub(super) fn member_ticket(
    network: NetworkId,
    subject: [u8; 32],
    authority: &Identity,
    not_before: u64,
    expires: u64,
) -> Result<Ticket> {
    Ticket::sign(
        TicketClaims {
            network,
            subject,
            revision: 1,
            not_before,
            expires,
            relay: true,
            data: true,
            revoked: false,
        },
        authority,
    )
}

pub(super) fn member_limits() -> crate::Limits {
    crate::Limits {
        memory_bytes: crate::Limits::default().memory_bytes + crate::management::MEMORY_BOUND,
        ..Default::default()
    }
}

pub(super) fn loopback(ip: IpAddr, error: &'static str) -> Result<Interface> {
    // SAFETY: the static interface name is NUL terminated and valid through the call.
    let index = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
    if index == 0 {
        return Err(Error::Invalid(error));
    }
    Ok(Interface {
        name: "lo".into(),
        index,
        addresses: vec![ip],
    })
}

pub(super) fn endpoint(host: Host, address: impl Into<SocketAddr>) -> Endpoint {
    Endpoint {
        host,
        protocol: Protocol::Udp,
        address: address.into(),
    }
}

pub(super) fn listener(address: impl Into<SocketAddr>, sources: &[IpAddr]) -> Listener {
    Listener {
        protocol: Protocol::Udp,
        address: address.into(),
        sources: sources
            .iter()
            .map(|&network| Source {
                network,
                prefix: if network.is_ipv4() { 32 } else { 128 },
            })
            .collect(),
    }
}

/// Keep the bind tuple explicit: this does not grant authority or select an interface/source.
#[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
pub(super) fn bind_udp(address: impl ToSocketAddrs, timeout: Duration) -> Result<UdpSocket> {
    let socket = UdpSocket::bind(address)?;
    socket.set_read_timeout(Some(timeout))?;
    Ok(socket)
}

pub(super) fn dht_actor(
    address: SocketAddrV4,
    bootstrap: &[SocketAddrV4],
    server: bool,
    error: &'static str,
) -> Result<Dht> {
    let mut builder = Dht::builder();
    if server {
        builder.server_mode();
    } else {
        builder.client_only();
    }
    builder
        .bind_address(*address.ip())
        .port(address.port())
        .bootstrap(bootstrap);
    builder.build().map_err(|_| Error::Invalid(error))
}

pub(super) fn dht_shutdown(dht: &Dht, error: &'static str) -> Result<()> {
    dht.shutdown_timeout(Duration::from_secs(2))
        .map_err(|_| Error::Invalid(error))
}

#[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
pub(super) fn unix_time(error: &'static str) -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid(error))?
        .as_secs())
}

pub(super) fn logical_time(started: Instant, wall_base: u64) -> (u64, u64) {
    let now = started.elapsed().as_millis() as u64;
    (wall_base + now / 1000, now)
}

pub(super) fn poll_nodes(nodes: &mut [Node], wall: u64, now: u64) -> Result<()> {
    for node in nodes {
        node.poll(wall, now)?;
    }
    Ok(())
}

const POLL_INTERVAL: Duration = Duration::from_millis(2);

fn retry(deadline: Instant, error: &'static str) -> Result<()> {
    if Instant::now() >= deadline {
        return Err(Error::Invalid(error));
    }
    Ok(())
}

/// Poll before checking the deadline: a ready value (or a poll error) wins on that round.
/// The closure owns the case's clock and readiness criteria; one deadline can span many waits.
pub(super) fn poll_until<T>(
    deadline: Instant,
    error: &'static str,
    mut poll: impl FnMut() -> Result<Option<T>>,
) -> Result<T> {
    loop {
        if let Some(value) = poll()? {
            return Ok(value);
        }
        retry(deadline, error)?;
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// A strict observation window for fixtures that stop collecting evidence at the deadline.
/// `None` on expiry lets the caller log its own last counters before reporting the miss.
#[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
pub(super) fn poll_before<T>(
    deadline: Instant,
    interval: Duration,
    mut poll: impl FnMut() -> Result<Option<T>>,
) -> Result<Option<T>> {
    while Instant::now() < deadline {
        if let Some(value) = poll()? {
            return Ok(Some(value));
        }
        std::thread::sleep(interval);
    }
    Ok(None)
}

// Mapping work runs on the current-thread runtime, so let its tasks progress between polls.
#[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
pub(super) async fn poll_until_async<T>(
    deadline: Instant,
    error: &'static str,
    mut poll: impl FnMut() -> Result<Option<T>>,
) -> Result<T> {
    loop {
        if let Some(value) = poll()? {
            return Ok(value);
        }
        retry(deadline, error)?;
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

#[test]
fn deadline_poll_preserves_readiness_timeout_and_poll_error() {
    let deadline = Instant::now();
    assert_eq!(poll_until(deadline, "deadline", || Ok(Some(7))).unwrap(), 7);
    let mut rounds = 0;
    assert!(matches!(
        poll_until(deadline, "deadline", || {
            rounds += 1;
            Ok(None::<()>)
        }),
        Err(Error::Invalid("deadline"))
    ));
    assert_eq!(rounds, 1);
    assert!(matches!(
        poll_until::<()>(deadline, "deadline", || Err(Error::Invalid("poll"))),
        Err(Error::Invalid("poll"))
    ));

    #[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
    assert_eq!(
        poll_before(deadline, Duration::ZERO, || -> Result<Option<()>> {
            panic!("expired strict observation window was polled")
        })
        .unwrap(),
        None,
    );
}
