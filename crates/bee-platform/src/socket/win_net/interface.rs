//! Windows UDP socket 的网卡身份、地址与出口约束。
use arc_swap::ArcSwapOption;
use bee_core::native::Protocol;
use bee_core::policy::TransportPolicy;
use bee_core::{Error, Result, RpcFailure};
use bee_interface::WindowsAdapter;
use std::{
    io,
    net::{SocketAddr, UdpSocket},
    os::windows::io::AsRawSocket,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};
use windows::{
    Win32::Networking::WinSock::{
        IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET, getsockopt, setsockopt,
    },
    core::PSTR,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    local: SocketAddr,
    stable_id: String,
    index: u32,
}

// 查询由单个后台线程发起；采集起点决定有效期，慢查询不能延长旧事实的寿命。
const SNAPSHOT_MAX_AGE: Duration = Duration::from_millis(250);
const SNAPSHOT_INTERVAL: Duration = Duration::from_millis(50);

struct Snapshot {
    started: Instant,
    adapters: Arc<Vec<WindowsAdapter>>,
    revision: u64,
}

#[derive(Clone)]
pub struct SnapshotLease {
    started: Instant,
    adapters: Arc<Vec<WindowsAdapter>>,
    revision: u64,
    current_revision: Arc<AtomicU64>,
    #[cfg(any(test, feature = "test-harness"))]
    expired: bool,
}
impl SnapshotLease {
    pub fn ensure_fresh(&self) -> Result<()> {
        #[cfg(any(test, feature = "test-harness"))]
        if self.expired {
            return Err(pending(SnapshotPending::Stale));
        }
        if self.current_revision.load(Ordering::Acquire) != self.revision {
            return Err(pending(SnapshotPending::Changed));
        }
        if Instant::now()
            .checked_duration_since(self.started)
            .is_some_and(|age| age < SNAPSHOT_MAX_AGE)
        {
            Ok(())
        } else {
            Err(pending(SnapshotPending::Stale))
        }
    }
}
#[cfg(any(test, feature = "test-harness"))]
impl SnapshotLease {
    pub fn expired_for_test(&self) -> Self {
        let mut lease = self.clone();
        lease.expired = true;
        lease
    }
}
impl std::ops::Deref for SnapshotLease {
    type Target = [WindowsAdapter];
    fn deref(&self) -> &Self::Target {
        &self.adapters
    }
}
impl AsRef<Vec<WindowsAdapter>> for SnapshotLease {
    fn as_ref(&self) -> &Vec<WindowsAdapter> {
        &self.adapters
    }
}

fn is_fresh(snapshot: &Snapshot, now: Instant) -> bool {
    now.checked_duration_since(snapshot.started)
        .is_some_and(|age| age < SNAPSHOT_MAX_AGE)
}

#[derive(Debug, thiserror::Error)]
enum SnapshotPending {
    #[error("Windows interface snapshot unavailable: AwaitingRefresh")]
    AwaitingRefresh,
    #[error("Windows interface snapshot unavailable: Empty")]
    Empty,
    #[error("Windows interface snapshot unavailable: Stale")]
    Stale,
    #[error("Windows interface snapshot unavailable: Changed")]
    Changed,
}

pub fn is_snapshot_unavailable(error: &Error) -> bool {
    matches!(error, Error::Io(error) if error.kind() == io::ErrorKind::WouldBlock
        && error.get_ref().is_some_and(|cause| cause.is::<SnapshotPending>()))
}

fn pending(reason: SnapshotPending) -> Error {
    io::Error::new(io::ErrorKind::WouldBlock, reason).into()
}

pub fn snapshot_pending() -> Error {
    pending(SnapshotPending::AwaitingRefresh)
}

struct SnapshotWaiter(Option<Waker>);
impl Drop for SnapshotWaiter {
    fn drop(&mut self) {
        if let Some(waker) = self.0.take() {
            waker.wake();
        }
    }
}

struct SnapshotCache {
    current: ArcSwapOption<Snapshot>,
    revision: Arc<AtomicU64>,
    waiters: mpsc::SyncSender<SnapshotWaiter>,
}
type SnapshotState = Arc<SnapshotCache>;

fn publish_snapshot(
    state: &SnapshotCache,
    waiters: &mpsc::Receiver<SnapshotWaiter>,
    observed: Option<Snapshot>,
) -> bool {
    let previous = state.current.load_full();
    let changed = match (&previous, &observed) {
        (Some(previous), Some(current)) => previous.adapters != current.adapters,
        (None, None) => false,
        _ => true,
    };
    let revision = if changed {
        match state
            .revision
            .try_update(Ordering::AcqRel, Ordering::Acquire, |revision| {
                revision.checked_add(1).filter(|next| *next < u64::MAX)
            }) {
            Ok(revision) => revision + 1,
            Err(_) => {
                state.revision.store(u64::MAX, Ordering::Release);
                state.current.store(None);
                return false;
            }
        }
    } else {
        state.revision.load(Ordering::Acquire)
    };
    state.current.store(observed.map(|mut current| {
        current.revision = revision;
        Arc::new(current)
    }));
    for waiter in waiters.try_iter() {
        drop(waiter);
    }
    true
}

static SNAPSHOTS: OnceLock<Option<SnapshotState>> = OnceLock::new();

struct WakeOnExit {
    receiver: Option<mpsc::Receiver<SnapshotWaiter>>,
    state: SnapshotState,
}
impl Drop for WakeOnExit {
    fn drop(&mut self) {
        self.state.revision.store(u64::MAX, Ordering::Release);
        self.state.current.store(None);
        drop(self.receiver.take());
    }
}

fn start_snapshots() -> Option<SnapshotState> {
    let (waiters, pending) = mpsc::sync_channel::<SnapshotWaiter>(1024);
    let state = Arc::new(SnapshotCache {
        current: ArcSwapOption::empty(),
        revision: Arc::new(AtomicU64::new(1)),
        waiters,
    });
    let worker = Arc::clone(&state);
    std::thread::Builder::new()
        .name("bee-interface-snapshot".into())
        .spawn(move || {
            let pending = WakeOnExit {
                receiver: Some(pending),
                state: Arc::clone(&worker),
            };
            loop {
                let started = Instant::now();
                let observed = bee_interface::windows_adapters(started + SNAPSHOT_MAX_AGE)
                    .ok()
                    .filter(|_| started.elapsed() < SNAPSHOT_MAX_AGE)
                    .map(|adapters| Snapshot {
                        started,
                        adapters: Arc::new(adapters),
                        revision: 0,
                    });
                let Some(receiver) = &pending.receiver else {
                    break;
                };
                if !publish_snapshot(&worker, receiver, observed) {
                    break;
                }
                std::thread::sleep(SNAPSHOT_INTERVAL);
            }
        })
        .ok()?;
    Some(state)
}

fn cache() -> Result<&'static SnapshotState> {
    SNAPSHOTS
        .get_or_init(start_snapshots)
        .as_ref()
        .ok_or(Error::Rpc(RpcFailure::WindowsInterfaceWorker))
}

pub fn snapshot() -> Result<SnapshotLease> {
    snapshot_from(cache()?)
}

fn snapshot_from(state: &SnapshotCache) -> Result<SnapshotLease> {
    let current = state
        .current
        .load_full()
        .ok_or_else(|| pending(SnapshotPending::Empty))?;
    if !is_fresh(&current, Instant::now()) {
        return Err(pending(SnapshotPending::Stale));
    }
    if state.revision.load(Ordering::Acquire) != current.revision {
        return Err(pending(SnapshotPending::Changed));
    }
    Ok(SnapshotLease {
        started: current.started,
        adapters: Arc::clone(&current.adapters),
        revision: current.revision,
        current_revision: Arc::clone(&state.revision),
        #[cfg(any(test, feature = "test-harness"))]
        expired: false,
    })
}

pub fn wait_snapshot_update(cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let state = match cache() {
        Ok(state) => state,
        Err(error) => return Poll::Ready(Err(io::Error::other(error.to_string()))),
    };
    wait_snapshot_update_from(state, cx)
}

fn wait_snapshot_update_from(state: &SnapshotCache, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    match state
        .waiters
        .try_send(SnapshotWaiter(Some(cx.waker().clone())))
    {
        Ok(()) => {}
        Err(mpsc::TrySendError::Full(mut waiter)) => {
            waiter.0.take();
            return Poll::Ready(Err(io::Error::other(
                "Windows interface waiter limit reached",
            )));
        }
        Err(mpsc::TrySendError::Disconnected(mut waiter)) => {
            waiter.0.take();
            return Poll::Ready(Err(io::Error::other("Windows interface worker stopped")));
        }
    }
    Poll::Pending
}

pub fn poll_snapshot(cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let state = match cache() {
        Ok(state) => state,
        Err(error) => return Poll::Ready(Err(io::Error::other(error.to_string()))),
    };
    poll_snapshot_from(state, cx)
}

fn poll_snapshot_from(state: &SnapshotCache, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    match snapshot_from(state) {
        Ok(_) => return Poll::Ready(Ok(())),
        Err(error) if !is_snapshot_unavailable(&error) => {
            return Poll::Ready(Err(io::Error::other(error.to_string())));
        }
        Err(_) => {}
    }
    if let Poll::Ready(result) = wait_snapshot_update_from(state, cx) {
        return Poll::Ready(result);
    }
    if snapshot_from(state).is_ok() {
        Poll::Ready(Ok(()))
    } else {
        Poll::Pending
    }
}

#[cfg(any(test, feature = "test-harness"))]
pub fn wait_for_snapshot() {
    let deadline = Instant::now() + Duration::from_secs(3);
    while snapshot().is_err() {
        assert!(
            Instant::now() < deadline,
            "Windows interface snapshot unavailable"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn interface_for(local: SocketAddr, adapters: &[WindowsAdapter]) -> Result<Interface> {
    if local.ip().is_unspecified() || local.ip().is_multicast() {
        return Err(Error::Invalid("WINDOWS_INTERFACE_ADDRESS"));
    }
    let mut matches = adapters.iter().filter(|adapter| {
        let scope_matches = match local {
            SocketAddr::V6(address) if address.scope_id() != 0 => {
                adapter.ipv6_index == Some(address.scope_id())
            }
            _ => true,
        };
        scope_matches
            && adapter
                .addresses
                .iter()
                .any(|address| address.ip == local.ip())
    });
    let adapter = matches
        .next()
        .ok_or(Error::Invalid("WINDOWS_INTERFACE_ADDRESS"))?;
    if matches.next().is_some()
        || !adapter.up
        || adapter.stable_id.is_empty()
        || adapters
            .iter()
            .filter(|other| other.stable_id == adapter.stable_id)
            .count()
            != 1
    {
        return Err(Error::Invalid("WINDOWS_INTERFACE_IDENTITY"));
    }
    let address = adapter
        .addresses
        .iter()
        .find(|address| address.ip == local.ip())
        .ok_or(Error::Invalid("WINDOWS_INTERFACE_ADDRESS"))?;
    if address.flags.tentative || address.flags.duplicate || address.flags.deprecated {
        return Err(Error::Invalid("WINDOWS_INTERFACE_ADDRESS"));
    }
    let index = if local.is_ipv4() {
        adapter.ipv4_index
    } else {
        adapter.ipv6_index
    }
    .filter(|index| *index != 0)
    .ok_or(Error::Invalid("WINDOWS_INTERFACE_INDEX"))?;
    if let SocketAddr::V6(address) = local
        && address.scope_id() != index
        && (address.ip().is_unicast_link_local() || address.scope_id() != 0)
    {
        return Err(Error::Invalid("WINDOWS_INTERFACE_SCOPE"));
    }
    Ok(Interface {
        local,
        stable_id: adapter.stable_id.clone(),
        index,
    })
}

fn option(local: SocketAddr, index: u32) -> (i32, i32, [u8; 4]) {
    if local.is_ipv4() {
        (IPPROTO_IP.0, IP_UNICAST_IF, index.to_be_bytes())
    } else {
        (IPPROTO_IPV6.0, IPV6_UNICAST_IF, index.to_ne_bytes())
    }
}

impl Interface {
    pub fn try_bind_direct(
        socket: &UdpSocket,
        policy: &dyn TransportPolicy,
    ) -> Result<(Option<Self>, bool)> {
        let local = socket.local_addr()?;
        let required = policy.check_bind(Protocol::Udp, local)?;
        if local.ip().is_unspecified() {
            return if required == 0 {
                Ok((None, false))
            } else {
                Err(Error::Rpc(RpcFailure::WindowsInterfaceDenied))
            };
        }
        let adapters = match snapshot() {
            Ok(adapters) => adapters,
            Err(error) if is_snapshot_unavailable(&error) => {
                // 在 socket 对外可见前开启，避免 Pending 期间入队的报文缺少入接口信息。
                super::receive::enable(socket, local.is_ipv4())?;
                return Ok((None, true));
            }
            Err(error) => return Err(error),
        };
        match interface_for(local, &adapters) {
            Ok(_) => {
                adapters.ensure_fresh()?;
                let interface = Self::bind_with_snapshot(
                    socket,
                    local,
                    policy,
                    Protocol::Udp,
                    false,
                    &adapters,
                )?;
                super::receive::enable(socket, local.is_ipv4())?;
                adapters.ensure_fresh()?;
                Ok((Some(interface), false))
            }
            Err(_) if required == 0 => Ok((None, false)),
            Err(error) => Err(error),
        }
    }

    pub fn bind(socket: &UdpSocket, policy: &dyn TransportPolicy) -> Result<Self> {
        let interface = Self::bind_for(socket, socket.local_addr()?, policy, Protocol::Udp, false)?;
        super::receive::enable(socket, interface.local.is_ipv4())?;
        Ok(interface)
    }

    pub fn bind_for(
        socket: &impl AsRawSocket,
        local: SocketAddr,
        policy: &dyn TransportPolicy,
        protocol: Protocol,
        outbound: bool,
    ) -> Result<Self> {
        let adapters = snapshot()?;
        adapters.ensure_fresh()?;
        let interface =
            Self::bind_with_snapshot(socket, local, policy, protocol, outbound, &adapters)?;
        adapters.ensure_fresh()?;
        Ok(interface)
    }

    fn bind_with_snapshot(
        socket: &impl AsRawSocket,
        local: SocketAddr,
        policy: &dyn TransportPolicy,
        protocol: Protocol,
        outbound: bool,
        adapters: &[WindowsAdapter],
    ) -> Result<Self> {
        let interface = interface_for(local, adapters)?;
        let permitted = if outbound {
            policy.check_outbound_source(protocol, local)?
        } else {
            policy.check_bind(protocol, local)?
        };
        if permitted != 0 && permitted != interface.index {
            return Err(Error::Rpc(RpcFailure::WindowsInterfaceDenied));
        }
        let (level, name, value) = option(local, interface.index);
        // SAFETY: socket 是有效 UDP socket，value 是所选地址族需要的四字节索引。
        let status = unsafe {
            setsockopt(
                SOCKET(socket.as_raw_socket() as usize),
                level,
                name,
                Some(&value),
            )
        };
        if status != 0 {
            return Err(Error::Rpc(RpcFailure::WindowsInterfaceBind));
        }
        interface.check_for(socket, local, adapters, policy, protocol, outbound)?;
        Ok(interface)
    }

    pub fn local(&self) -> SocketAddr {
        self.local
    }

    pub fn index(&self) -> u32 {
        self.index
    }

    pub fn same_device(&self, other: &Self) -> bool {
        self.stable_id == other.stable_id
            && self.index == other.index
            && self.local.ip() == other.local.ip()
    }

    pub fn check(
        &self,
        socket: &UdpSocket,
        adapters: &[WindowsAdapter],
        policy: &dyn TransportPolicy,
    ) -> Result<()> {
        let local = socket.local_addr()?;
        if local != self.local {
            return Err(Error::Rpc(RpcFailure::WindowsInterfaceChanged));
        }
        let _ = policy;
        self.check_identity(socket, local, adapters)
    }

    pub fn check_for(
        &self,
        socket: &impl AsRawSocket,
        local: SocketAddr,
        adapters: &[WindowsAdapter],
        policy: &dyn TransportPolicy,
        protocol: Protocol,
        outbound: bool,
    ) -> Result<()> {
        self.check_identity(socket, local, adapters)?;
        let permitted = if outbound {
            policy.check_outbound_source(protocol, local)?
        } else {
            policy.check_bind(protocol, local)?
        };
        if permitted != 0 && permitted != self.index {
            return Err(Error::Rpc(RpcFailure::WindowsInterfaceDenied));
        }
        Ok(())
    }

    fn check_identity(
        &self,
        socket: &impl AsRawSocket,
        local: SocketAddr,
        adapters: &[WindowsAdapter],
    ) -> Result<()> {
        let current = interface_for(local, adapters)?;
        if current.stable_id != self.stable_id
            || current.index != self.index
            || local.ip() != self.local.ip()
        {
            return Err(Error::Rpc(RpcFailure::WindowsInterfaceChanged));
        }
        let (level, name, _) = option(local, self.index);
        let expected = self.index.to_ne_bytes();
        let mut value = [0u8; 4];
        let mut size = value.len() as i32;
        // SAFETY: value 和 size 为可写缓冲区，且长度足以容纳四字节索引。
        let status = unsafe {
            getsockopt(
                SOCKET(socket.as_raw_socket() as usize),
                level,
                name,
                PSTR(value.as_mut_ptr()),
                &mut size,
            )
        };
        if status != 0 || size != 4 || value != expected {
            return Err(Error::Rpc(RpcFailure::WindowsInterfaceBind));
        }
        Ok(())
    }
}

pub fn check_sockets(
    interfaces: &[(Interface, u64)],
    sockets: &[crate::socket::Io<UdpSocket>],
    policy: &dyn TransportPolicy,
) -> Result<()> {
    if interfaces.len() != sockets.len() {
        return Err(Error::Rpc(RpcFailure::WindowsInterfaceChanged));
    }
    let adapters = snapshot()?;
    for ((interface, generation), socket) in interfaces.iter().zip(sockets) {
        if *generation != socket.generation() {
            return Err(Error::Rpc(RpcFailure::WindowsSocketUnauthorized));
        }
        interface.check(socket, &adapters, policy)?;
    }
    adapters.ensure_fresh()?;
    Ok(())
}

pub fn check_socket(
    interfaces: &[(Interface, u64)],
    socket: &crate::socket::Io<UdpSocket>,
    policy: &dyn TransportPolicy,
) -> Result<SnapshotLease> {
    let (interface, _) = interfaces
        .iter()
        .find(|(_, generation)| *generation == socket.generation())
        .ok_or(Error::Rpc(RpcFailure::WindowsSocketUnauthorized))?;
    let adapters = snapshot()?;
    interface.check(socket, &adapters, policy)?;
    adapters.ensure_fresh()?;
    Ok(adapters)
}

pub fn check_socket_with_snapshot(
    interfaces: &[(Interface, u64)],
    socket: &crate::socket::Io<UdpSocket>,
    policy: &dyn TransportPolicy,
    adapters: &SnapshotLease,
) -> Result<()> {
    let (interface, _) = interfaces
        .iter()
        .find(|(_, generation)| *generation == socket.generation())
        .ok_or(Error::Rpc(RpcFailure::WindowsSocketUnauthorized))?;
    interface.check(socket, adapters, policy)?;
    adapters.ensure_fresh()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_publication_wakes_unavailable_reader() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::Wake;

        struct WakeCount(AtomicUsize);
        impl Wake for WakeCount {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let (sender, receiver) = mpsc::sync_channel(4);
        let cache = SnapshotCache {
            current: ArcSwapOption::empty(),
            revision: Arc::new(AtomicU64::new(1)),
            waiters: sender,
        };
        let counter = Arc::new(WakeCount(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&counter));
        let mut cx = Context::from_waker(&waker);
        assert!(poll_snapshot_from(&cache, &mut cx).is_pending());
        assert_eq!(counter.0.load(Ordering::Relaxed), 0);
        assert!(publish_snapshot(
            &cache,
            &receiver,
            Some(Snapshot {
                started: Instant::now(),
                adapters: Arc::new(Vec::new()),
                revision: 0,
            })
        ));
        assert_eq!(counter.0.load(Ordering::Relaxed), 1);
        assert!(matches!(
            poll_snapshot_from(&cache, &mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(snapshot_from(&cache).unwrap().ensure_fresh().is_ok());

        assert!(publish_snapshot(&cache, &receiver, None));
        assert!(poll_snapshot_from(&cache, &mut cx).is_pending());
        assert_eq!(counter.0.load(Ordering::Relaxed), 1);
        assert!(publish_snapshot(
            &cache,
            &receiver,
            Some(Snapshot {
                started: Instant::now(),
                adapters: Arc::new(Vec::new()),
                revision: 0,
            })
        ));
        assert_eq!(counter.0.load(Ordering::Relaxed), 2);
        assert!(matches!(
            poll_snapshot_from(&cache, &mut cx),
            Poll::Ready(Ok(()))
        ));
    }

    use bee_interface::{Address, AddressFlags};

    fn adapter() -> WindowsAdapter {
        WindowsAdapter {
            stable_id: "{adapter}".into(),
            ipv4_index: Some(4),
            ipv6_index: Some(6),
            up: true,
            addresses: vec![
                Address {
                    ip: "192.0.2.4".parse().unwrap(),
                    flags: AddressFlags::default(),
                },
                Address {
                    ip: "fe80::1".parse().unwrap(),
                    flags: AddressFlags::default(),
                },
            ],
        }
    }

    #[test]
    fn leases_survive_equal_refresh_and_retire_on_change_or_failure() {
        let (sender, receiver) = mpsc::sync_channel(8);
        let cache = SnapshotCache {
            current: ArcSwapOption::empty(),
            revision: Arc::new(AtomicU64::new(1)),
            waiters: sender,
        };
        let make = |adapters| {
            Some(Snapshot {
                started: Instant::now(),
                adapters: Arc::new(adapters),
                revision: 0,
            })
        };
        assert!(publish_snapshot(&cache, &receiver, make(vec![adapter()])));
        let first = snapshot_from(&cache).unwrap();
        assert!(publish_snapshot(&cache, &receiver, make(vec![adapter()])));
        assert!(first.ensure_fresh().is_ok());
        let mut changed = adapter();
        changed.stable_id.push_str("-changed");
        assert!(publish_snapshot(&cache, &receiver, make(vec![changed])));
        assert!(
            first
                .ensure_fresh()
                .is_err_and(|error| is_snapshot_unavailable(&error))
        );
        let next = snapshot_from(&cache).unwrap();
        assert!(publish_snapshot(&cache, &receiver, None));
        assert!(
            next.ensure_fresh()
                .is_err_and(|error| is_snapshot_unavailable(&error))
        );
    }

    #[test]
    fn stopped_worker_invalidates_lease_and_wakes_waiters() {
        use std::sync::atomic::AtomicUsize;
        struct Counter(AtomicUsize);
        impl std::task::Wake for Counter {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let (sender, receiver) = mpsc::sync_channel(8);
        let state = Arc::new(SnapshotCache {
            current: ArcSwapOption::empty(),
            revision: Arc::new(AtomicU64::new(1)),
            waiters: sender,
        });
        assert!(publish_snapshot(
            &state,
            &receiver,
            Some(Snapshot {
                started: Instant::now(),
                adapters: Arc::new(vec![adapter()]),
                revision: 0,
            })
        ));
        let lease = snapshot_from(&state).unwrap();
        let count = Arc::new(Counter(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&count));
        let mut cx = Context::from_waker(&waker);
        assert!(wait_snapshot_update_from(&state, &mut cx).is_pending());
        drop(WakeOnExit {
            receiver: Some(receiver),
            state: Arc::clone(&state),
        });
        assert!(
            lease
                .ensure_fresh()
                .is_err_and(|error| is_snapshot_unavailable(&error))
        );
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        assert!(matches!(
            wait_snapshot_update_from(&state, &mut cx),
            Poll::Ready(Err(_))
        ));
    }

    #[test]
    fn expired_snapshot_is_rejected_and_new_snapshot_recovers() {
        let started = Instant::now();
        let old = Snapshot {
            started,
            adapters: Arc::new(vec![adapter()]),
            revision: 0,
        };
        assert!(is_fresh(&old, started));
        assert!(!is_fresh(&old, started + SNAPSHOT_MAX_AGE));
        let refreshed = Snapshot {
            started: started + SNAPSHOT_MAX_AGE,
            adapters: Arc::new(vec![adapter()]),
            revision: 0,
        };
        assert!(is_fresh(&refreshed, started + SNAPSHOT_MAX_AGE));
    }

    #[test]
    fn address_family_identity_and_scope_are_checked() {
        let a = adapter();
        let v4 = interface_for("192.0.2.4:42".parse().unwrap(), std::slice::from_ref(&a)).unwrap();
        assert_eq!(v4.index, 4);
        let v6_address = |scope| {
            SocketAddr::V6(std::net::SocketAddrV6::new(
                "fe80::1".parse().unwrap(),
                42,
                0,
                scope,
            ))
        };
        let v6 = interface_for(v6_address(6), std::slice::from_ref(&a)).unwrap();
        assert_eq!(v6.index, 6);
        assert!(interface_for(v6_address(4), std::slice::from_ref(&a)).is_err());
        let mut second = a.clone();
        second.stable_id = "{second}".into();
        second.ipv6_index = Some(9);
        assert_eq!(
            interface_for(v6_address(6), &[a.clone(), second.clone()])
                .unwrap()
                .index,
            6
        );
        assert_eq!(
            interface_for(v6_address(9), &[a.clone(), second])
                .unwrap()
                .index,
            9
        );
        assert!(interface_for("192.0.2.4:42".parse().unwrap(), &[a.clone(), a.clone()]).is_err());
        let mut changed = a;
        changed.stable_id = "{other}".into();
        assert_ne!(
            v4,
            interface_for("192.0.2.4:42".parse().unwrap(), &[changed.clone()]).unwrap()
        );
        changed.addresses[0].flags.duplicate = true;
        assert!(interface_for("192.0.2.4:42".parse().unwrap(), &[changed]).is_err());
    }

    #[test]
    fn loopback_socket_binds_and_rejects_changed_adapter_identity() {
        wait_for_snapshot();
        let policy = bee_core::policy::DirectPolicy::default();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let interface = Interface::bind(&socket, &policy).unwrap();
        let mut adapters = snapshot().unwrap().as_ref().clone();
        interface.check(&socket, &adapters, &policy).unwrap();
        let adapter = adapters
            .iter_mut()
            .find(|item| item.stable_id == interface.stable_id)
            .unwrap();
        adapter.stable_id.push_str("-changed");
        assert!(interface.check(&socket, &adapters, &policy).is_err());
    }

    #[test]
    fn pktinfo_must_be_enabled_before_datagram_arrives() {
        wait_for_snapshot();
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let local = receiver.local_addr().unwrap();
        let interface = interface_for(local, &snapshot().unwrap()).unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.send_to(b"before", local).unwrap();
        let mut bytes = [0; 16];
        let (queued, _) = receiver.peek_from(&mut bytes).unwrap();
        assert_eq!(&bytes[..queued], b"before");
        super::super::receive::enable(&receiver, true).unwrap();
        let old = super::super::receive::recv(&receiver, &mut bytes, local, interface.index());
        assert!(
            matches!(
                old,
                Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                    field: "Windows packet information",
                    ..
                }))
            ),
            "before-enable result: {old:?}"
        );
        sender.send_to(b"after", local).unwrap();
        let (length, remote) =
            super::super::receive::recv(&receiver, &mut bytes, local, interface.index()).unwrap();
        assert_eq!(&bytes[..length], b"after");
        assert_eq!(remote, sender.local_addr().unwrap());
    }

    #[test]
    fn recvmsg_checks_actual_inbound_interface() {
        wait_for_snapshot();
        let policy = bee_core::policy::DirectPolicy::default();
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let interface = Interface::bind(&receiver, &policy).unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut data = [0; 8];
        sender.send_to(b"ok", interface.local()).unwrap();
        let (length, source) =
            super::super::receive::recv(&receiver, &mut data, interface.local(), interface.index())
                .unwrap();
        assert_eq!(&data[..length], b"ok");
        assert_eq!(source, sender.local_addr().unwrap());
        sender.send_to(b"no", interface.local()).unwrap();
        assert!(matches!(
            super::super::receive::recv(
                &receiver,
                &mut data,
                interface.local(),
                interface.index().wrapping_add(1)
            ),
            Err(Error::Transport(
                bee_core::TransportError::PolicyDatagramDenied
            ))
        ));
    }

    #[test]
    fn outbound_indices_use_the_address_family_byte_order() {
        assert_eq!(
            option("192.0.2.4:42".parse().unwrap(), 0x01020304).2,
            [1, 2, 3, 4]
        );
        assert_eq!(
            option("[::1]:42".parse().unwrap(), 0x01020304).2,
            0x01020304u32.to_ne_bytes()
        );
    }
}
