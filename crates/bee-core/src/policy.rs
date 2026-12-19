//! Host transport policy: the seam between the protocol core and the operating system.
//!
//! Everything here is a declaration plus local accounting. Nothing opens a socket, inspects
//! a packet or attests an OS fact: [`TransportPolicy`] decides whether a transport operation
//! is admissible, and the caller that already owns the descriptor performs it. A policy
//! implementation therefore never widens protocol safety — it can only narrow it.
//!
//! [`DirectPolicy`] is the production default: it enforces address shape and the shared rate
//! ceilings, keeps no expiry, and grants no allowlist. A deployment that needs an explicit
//! host/endpoint allowlist implements [`TransportPolicy`] itself (for example over a
//! fixed-build native permit) without changing any protocol module.
use crate::native::Protocol;
use crate::transport::is_unicast_target;
use crate::{Error, NodeId, Result, TransportError};
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

/// Largest connection reservation a [`Limits`] declaration may request.
pub const MAX_CONNECTIONS: u16 = 4096;
/// 字节桶的声明上限为 1 GiB/s。
pub const MAX_BYTES_PER_SECOND: u64 = 1_073_741_824;
/// Largest control-object rate a [`Limits`] declaration may request.
pub const MAX_CONTROL_OBJECTS_PER_SECOND: u16 = 4096;

/// Small assertion helper shared by the policy and native declaration checks.
pub(crate) fn require(ok: bool, error: Error) -> Result<()> {
    if ok { Ok(()) } else { Err(error) }
}

/// One whole token of either bucket: the accounting unit of every rate limit here.
pub(crate) const UNIT: u128 = 1_000_000_000;

/// Byte-bucket capacity implied by a declared limit.
pub(crate) fn capacity_bytes(limits: Limits) -> u128 {
    u128::from(limits.max_bytes_per_second) * UNIT
}

/// Control-bucket capacity implied by a declared limit.
pub(crate) fn capacity_control(limits: Limits) -> u128 {
    u128::from(limits.control_objects_per_second) * UNIT
}

/// Refill both buckets for `elapsed` nanoseconds, capped at their declared capacity.
///
/// Sharing this arithmetic keeps every token bucket on one definition, so a refill can never
/// be more generous in one place than in another.
pub(crate) fn refill(bytes: &mut u128, control: &mut u128, limits: Limits, elapsed: u128) {
    *bytes = bytes
        .saturating_add(elapsed.saturating_mul(u128::from(limits.max_bytes_per_second)))
        .min(capacity_bytes(limits));
    *control = control
        .saturating_add(elapsed.saturating_mul(u128::from(limits.control_objects_per_second)))
        .min(capacity_control(limits));
}

/// Spend one datagram attempt atomically: both buckets must hold the charge before either is
/// debited, so a refused attempt never leaves a partial charge behind.
pub(crate) fn spend_datagram(
    bytes: &mut u128,
    control: &mut u128,
    amount: usize,
    error: TransportError,
) -> Result<()> {
    let cost = (amount as u128).saturating_mul(UNIT);
    if cost > *bytes || UNIT > *control {
        return Err(error.into());
    }
    *bytes -= cost;
    *control -= UNIT;
    Ok(())
}

/// Spend `amount` whole tokens from one bucket, failing closed when the balance is short.
pub(crate) fn spend(balance: &mut u128, amount: usize, error: TransportError) -> Result<()> {
    let cost = (amount as u128).saturating_mul(UNIT);
    if cost > *balance {
        return Err(error.into());
    }
    *balance -= cost;
    Ok(())
}

/// Declared transport ceilings for one Mesh node.
///
/// The ceilings are hard bounds, not recommendations: [`Limits::validate`] refuses a zero or
/// over-ceiling declaration before any shared state exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_connections: u16,
    /// 控制、未认证流量及按字节计费的传输共用；已认证的 UDP DATA 免计。
    pub max_bytes_per_second: u64,
    pub control_objects_per_second: u16,
}

impl Default for Limits {
    /// Bounds an ordinary host can serve without starving its own network stack.
    fn default() -> Self {
        Self {
            max_connections: 64,
            max_bytes_per_second: 64 * 1024 * 1024,
            control_objects_per_second: 1024,
        }
    }
}

impl Limits {
    /// Refuse a declaration outside the hard ceilings; zero is never a valid ceiling.
    pub fn validate(&self) -> Result<()> {
        require(
            (1..=MAX_CONNECTIONS).contains(&self.max_connections)
                && (1..=MAX_BYTES_PER_SECOND).contains(&self.max_bytes_per_second)
                && (1..=MAX_CONTROL_OBJECTS_PER_SECOND).contains(&self.control_objects_per_second),
            Error::Decode(crate::DecodeError::InvalidValue {
                field: "transport limits",
                reason: "a limit is outside its permitted range",
            }),
        )
    }
}

/// Whether one transport operation is admissible, and what it costs.
///
/// Implementations must be cheap, lock-bounded and free of I/O. Every method is a local
/// decision: `Ok` never proves reachability, membership or a peer's key possession, and the
/// Cookie/Noise/READY gates stay with their own modules.
pub trait TransportPolicy: Send + Sync {
    /// Whether the policy may still authorize operations; a closed policy stays closed.
    fn check_alive(&self) -> Result<()>;

    /// Host identity allowlist; never a Noise possession or membership proof.
    fn check_identity(&self, peer: NodeId) -> Result<()>;

    /// Destination authority for a pre-auth probe or reply.
    fn check_endpoint(&self, protocol: Protocol, remote: SocketAddr) -> Result<()>;

    /// Destination plus identity authority; still not a possession proof.
    fn check_peer(&self, protocol: Protocol, peer: NodeId, remote: SocketAddr) -> Result<()>;

    /// Local listener authority; returns the local interface index, `0` when unpublished.
    ///
    /// A bind names a *local* tuple, so port 0 is admissible (the OS chooses a free port) while
    /// the address still has to be one a host could own. Remote-target rules live in
    /// [`TransportPolicy::check_endpoint`] and [`TransportPolicy::check_peer`].
    fn check_bind(&self, protocol: Protocol, address: SocketAddr) -> Result<u32>;

    /// Local source authority for an outbound datagram.
    fn check_outbound_source(&self, protocol: Protocol, local: SocketAddr) -> Result<u32>;

    /// Inbound source authority for one accepted datagram on a bound listener.
    fn check_accept(
        &self,
        protocol: Protocol,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<u32>;

    /// Discovery authority for a peer whose identity is not known yet.
    fn check_discovery_endpoint(&self, protocol: Protocol, remote: SocketAddr) -> Result<()>;

    /// Discovery authority for an already allowlisted identity.
    fn check_discovery_peer(
        &self,
        protocol: Protocol,
        peer: NodeId,
        remote: SocketAddr,
    ) -> Result<()>;

    /// Public DHT rendezvous target.
    fn check_dht_endpoint(&self, remote: SocketAddrV4) -> Result<()>;

    /// Local interface index that owns `address`; `0` when this policy publishes none.
    fn interface_index(&self, address: IpAddr) -> Result<u32>;

    /// Charge one datagram attempt: `amount` bytes plus one control object, atomically.
    fn charge_datagram(&self, amount: usize) -> Result<()>;

    /// Charge `amount` bytes against the shared send bucket.
    fn charge_bytes(&self, amount: usize) -> Result<()>;

    /// Check peer authority before charging `amount` bytes against the shared send bucket.
    /// Policies that share accounting and authority state can do both under one lock.
    fn check_peer_and_charge_bytes(
        &self,
        protocol: Protocol,
        peer: NodeId,
        remote: SocketAddr,
        amount: usize,
    ) -> Result<()> {
        self.check_peer(protocol, peer, remote)?;
        self.charge_bytes(amount)
    }

    /// Charge `amount` control objects against the shared control bucket.
    fn charge_control(&self, amount: usize) -> Result<()>;

    /// Reserve `amount` bytes around exactly one nonblocking send syscall, refunding whatever
    /// the syscall proves it did not send. `write` must not re-enter the policy: the shared
    /// state lock is held across reservation, syscall and refund.
    fn with_write_budget(
        &self,
        amount: usize,
        write: &mut dyn FnMut() -> std::io::Result<usize>,
    ) -> Result<std::io::Result<usize>>;

    /// Declared ceilings of this policy; metadata only.
    fn limits(&self) -> Limits;

    /// The host permit behind this policy, when one exists.
    ///
    /// A permit is simultaneously the allowlist and the handle its native sockets are opened
    /// through, so exposing it here keeps the two from ever coming from different declarations.
    /// The default policy has none, and [`bee_core::native::NativePermit`] delegates to it.
    fn permit(&self) -> Option<&crate::native::NativePermit> {
        None
    }
}

struct DirectState {
    last_tick: Instant,
    bytes: u128,
    control: u128,
}

/// 默认策略校验单播地址，不维护允许列表、接口索引或到期时间。
/// 已认证的 UDP DATA 只查权限；其他 UDP 发送同时扣字节和控制对象，接收扣字节。
/// TCP 连接数由节点挂载连接时检查。
pub struct DirectPolicy {
    limits: Limits,
    closed: AtomicBool,
    state: Mutex<DirectState>,
}

impl DirectPolicy {
    /// Build a policy for the given ceilings; an out-of-range declaration is refused.
    pub fn new(limits: Limits) -> Result<Self> {
        limits.validate()?;
        Ok(Self {
            limits,
            closed: AtomicBool::new(false),
            state: Mutex::new(DirectState {
                last_tick: Instant::now(),
                bytes: capacity_bytes(limits),
                control: capacity_control(limits),
            }),
        })
    }

    /// Revoke this policy; every later authorization fails closed.
    pub fn close(&self) {
        // 与已获得预算的写操作串行，返回时在途写已结束。
        let _guard = self.state.lock();
        self.closed.store(true, Ordering::Release);
    }

    /// Borrow the shared accounting state for one decision, refilling it first.
    fn state(&self) -> Result<MutexGuard<'_, DirectState>> {
        self.advance(self.lock()?, Instant::now())
    }

    #[cfg(test)]
    fn state_at(&self, now: Instant) -> Result<MutexGuard<'_, DirectState>> {
        self.advance(self.lock()?, now)
    }

    fn lock(&self) -> Result<MutexGuard<'_, DirectState>> {
        self.state
            .lock()
            .map_err(|_| Error::Transport(TransportError::PolicyPoisoned))
    }

    /// Refill to `now`. A monotonic clock that stepped backwards rebases the baseline instead
    /// of closing the policy, so a VM suspend/resume cannot retire a live node.
    fn advance<'a>(
        &self,
        mut state: MutexGuard<'a, DirectState>,
        now: Instant,
    ) -> Result<MutexGuard<'a, DirectState>> {
        self.check_alive()?;
        if now >= state.last_tick {
            let elapsed = now.saturating_duration_since(state.last_tick).as_nanos();
            let DirectState { bytes, control, .. } = &mut *state;
            refill(bytes, control, self.limits, elapsed);
        }
        state.last_tick = now;
        Ok(state)
    }

    fn require_identity(peer: NodeId) -> Result<()> {
        require(
            peer != [0; 32],
            Error::Rpc(crate::RpcFailure::PermissionDenied),
        )
    }

    fn require_endpoint(remote: SocketAddr) -> Result<()> {
        require(
            is_unicast_target(remote),
            Error::Transport(TransportError::PolicyDatagramDenied),
        )
    }

    /// Charge one bucket against `now`; test seams share the production arithmetic.
    fn charge(&self, amount: usize, control: bool, now: Instant) -> Result<()> {
        let mut state = self.advance(self.lock()?, now)?;
        let balance = if control {
            &mut state.control
        } else {
            &mut state.bytes
        };
        spend(balance, amount, TransportError::PolicyRateLimited)
    }

    /// Charge one datagram attempt (bytes plus one control object) atomically.
    fn charge_datagram_at(&self, amount: usize, now: Instant) -> Result<()> {
        let mut state = self.advance(self.lock()?, now)?;
        let DirectState { bytes, control, .. } = &mut *state;
        spend_datagram(bytes, control, amount, TransportError::PolicyRateLimited)
    }

    /// Reserve, execute and refund one write against the shared byte bucket.
    fn reserve_write(
        &self,
        mut state: MutexGuard<'_, DirectState>,
        amount: usize,
        write: &mut dyn FnMut() -> std::io::Result<usize>,
    ) -> Result<std::io::Result<usize>> {
        spend(&mut state.bytes, amount, TransportError::PolicyRateLimited)?;
        let result = write();
        let sent = match &result {
            Ok(sent) if *sent > amount => {
                self.closed.store(true, Ordering::Release);
                return Err(Error::Transport(TransportError::PolicyWriteOverflow));
            }
            Ok(sent) => *sent,
            Err(_) => 0,
        };
        state.bytes = state
            .bytes
            .saturating_add((amount - sent) as u128 * UNIT)
            .min(capacity_bytes(self.limits));
        Ok(result)
    }

    #[cfg(test)]
    fn with_write_budget_at(
        &self,
        amount: usize,
        now: Instant,
        write: &mut dyn FnMut() -> std::io::Result<usize>,
    ) -> Result<std::io::Result<usize>> {
        self.reserve_write(self.state_at(now)?, amount, write)
    }
}

impl Default for DirectPolicy {
    fn default() -> Self {
        Self::new(Limits::default()).expect("default limits are inside the hard ceilings")
    }
}

impl TransportPolicy for DirectPolicy {
    fn check_alive(&self) -> Result<()> {
        require(
            !self.state.is_poisoned(),
            Error::Transport(TransportError::PolicyPoisoned),
        )?;
        require(
            !self.closed.load(Ordering::Acquire),
            Error::Transport(TransportError::PolicyClosed),
        )
    }

    fn check_identity(&self, peer: NodeId) -> Result<()> {
        self.check_alive()?;
        Self::require_identity(peer)
    }

    fn check_endpoint(&self, _protocol: Protocol, remote: SocketAddr) -> Result<()> {
        self.check_alive()?;
        Self::require_endpoint(remote)
    }

    fn check_peer(&self, _protocol: Protocol, peer: NodeId, remote: SocketAddr) -> Result<()> {
        self.check_identity(peer)?;
        Self::require_endpoint(remote)
    }

    /// A *local* listener, so port 0 is admissible: it asks the operating system to choose a
    /// free port on the named address, which is a concrete local tuple, not a remote target.
    /// The address itself still has to be a unicast one this host could own.
    fn check_bind(&self, _protocol: Protocol, address: SocketAddr) -> Result<u32> {
        self.check_alive()?;
        require(
            crate::transport::is_unicast_ip(address.ip()),
            Error::Rpc(crate::RpcFailure::PermissionDenied),
        )?;
        Ok(0)
    }

    fn check_outbound_source(&self, protocol: Protocol, local: SocketAddr) -> Result<u32> {
        self.check_bind(protocol, local)
    }

    /// The source is the decision here: `local` is the kernel's own address for an already
    /// bound listener, so a wildcard there only reports that the listener was bound to every
    /// interface, a choice [`TransportPolicy::check_bind`] already governs. The remote tuple
    /// still has to be a unicast target, so a group, broadcast or port-0 source is refused.
    fn check_accept(
        &self,
        _protocol: Protocol,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<u32> {
        self.check_alive()?;
        require(
            local.port() != 0 && !local.ip().is_multicast() && is_unicast_target(remote),
            Error::Transport(TransportError::PolicyDatagramDenied),
        )?;
        Ok(0)
    }

    fn check_discovery_endpoint(&self, protocol: Protocol, remote: SocketAddr) -> Result<()> {
        self.check_endpoint(protocol, remote)
    }

    fn check_discovery_peer(
        &self,
        protocol: Protocol,
        peer: NodeId,
        remote: SocketAddr,
    ) -> Result<()> {
        self.check_peer(protocol, peer, remote)
    }

    fn check_dht_endpoint(&self, remote: SocketAddrV4) -> Result<()> {
        self.check_alive()?;
        require(
            crate::native::public_dht_target(remote),
            Error::Rpc(crate::RpcFailure::PermissionDenied),
        )
    }

    fn interface_index(&self, address: IpAddr) -> Result<u32> {
        self.check_alive()?;
        require(
            is_unicast_target(SocketAddr::new(address, 1)),
            Error::Rpc(crate::RpcFailure::PermissionDenied),
        )?;
        Ok(0)
    }

    fn charge_datagram(&self, amount: usize) -> Result<()> {
        self.charge_datagram_at(amount, Instant::now())
    }

    fn charge_bytes(&self, amount: usize) -> Result<()> {
        self.charge(amount, false, Instant::now())
    }

    fn check_peer_and_charge_bytes(
        &self,
        _protocol: Protocol,
        peer: NodeId,
        remote: SocketAddr,
        amount: usize,
    ) -> Result<()> {
        let mut state = self.state()?;
        Self::require_identity(peer)?;
        Self::require_endpoint(remote)?;
        spend(&mut state.bytes, amount, TransportError::PolicyRateLimited)
    }

    fn charge_control(&self, amount: usize) -> Result<()> {
        self.charge(amount, true, Instant::now())
    }

    fn with_write_budget(
        &self,
        amount: usize,
        write: &mut dyn FnMut() -> std::io::Result<usize>,
    ) -> Result<std::io::Result<usize>> {
        self.reserve_write(self.state()?, amount, write)
    }

    fn limits(&self) -> Limits {
        self.limits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    /// 1 GiB/s is the widest declaration; tests use a small one so a bucket empties fast.
    fn limits() -> Limits {
        Limits {
            max_connections: 4,
            max_bytes_per_second: 10,
            control_objects_per_second: 2,
        }
    }

    fn policy() -> DirectPolicy {
        DirectPolicy::new(limits()).unwrap()
    }

    #[test]
    fn default_limits_are_inside_the_hard_ceilings() {
        assert!(Limits::default().validate().is_ok());
        assert!(
            Limits {
                max_connections: MAX_CONNECTIONS,
                max_bytes_per_second: MAX_BYTES_PER_SECOND,
                control_objects_per_second: MAX_CONTROL_OBJECTS_PER_SECOND,
            }
            .validate()
            .is_ok()
        );
        for limits in [
            Limits {
                max_connections: 0,
                ..Limits::default()
            },
            Limits {
                max_connections: MAX_CONNECTIONS + 1,
                ..Limits::default()
            },
            Limits {
                max_bytes_per_second: 0,
                ..Limits::default()
            },
            Limits {
                max_bytes_per_second: MAX_BYTES_PER_SECOND + 1,
                ..Limits::default()
            },
            Limits {
                control_objects_per_second: 0,
                ..Limits::default()
            },
            Limits {
                control_objects_per_second: MAX_CONTROL_OBJECTS_PER_SECOND + 1,
                ..Limits::default()
            },
        ] {
            assert!(matches!(
                limits.validate(),
                Err(Error::Decode(crate::DecodeError::InvalidValue {
                    field: "transport limits",
                    ..
                }))
            ));
            assert!(DirectPolicy::new(limits).is_err());
        }
    }

    #[test]
    fn direct_policy_accepts_any_unicast_target_and_refuses_the_rest() {
        let policy = policy();
        for address in [
            SocketAddr::from((Ipv4Addr::LOCALHOST, 47817)),
            SocketAddr::from((Ipv4Addr::new(100, 64, 1, 3), 4000)),
            SocketAddr::from((Ipv4Addr::new(8, 8, 8, 8), 6881)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 4000)),
            SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 3), 4000)),
        ] {
            assert!(policy.check_peer(Protocol::Udp, [7; 32], address).is_ok());
            assert!(policy.check_endpoint(Protocol::Tcp, address).is_ok());
            assert_eq!(policy.check_bind(Protocol::Udp, address).unwrap(), 0);
            assert!(policy.check_accept(Protocol::Udp, address, address).is_ok());
            assert_eq!(policy.interface_index(address.ip()).unwrap(), 0);
        }
        for address in [
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 4000)),
            SocketAddr::from((Ipv4Addr::BROADCAST, 4000)),
            SocketAddr::from((Ipv4Addr::new(224, 0, 0, 1), 4000)),
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 4000)),
            SocketAddr::from((Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1), 4000)),
        ] {
            assert!(
                matches!(
                    policy.check_endpoint(Protocol::Udp, address),
                    Err(Error::Transport(TransportError::PolicyDatagramDenied))
                ),
                "{address}"
            );
            // A wildcard, group or broadcast address is never a local listener either, whatever
            // the port; only a concrete address may ask the OS for an ephemeral one.
            assert!(
                policy.check_bind(Protocol::Udp, address).is_err(),
                "{address}"
            );
            assert!(policy.interface_index(address.ip()).is_err(), "{address}");
        }
        // Port 0 is never a remote target, but it is a valid local listener request.
        assert!(matches!(
            policy.check_endpoint(Protocol::Udp, "8.8.8.8:0".parse().unwrap()),
            Err(Error::Transport(TransportError::PolicyDatagramDenied))
        ));
        // Port 0 is a local listener request, not a remote target: the OS chooses the port.
        for address in [
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            SocketAddr::from((Ipv4Addr::new(192, 168, 1, 1), 0)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
        ] {
            assert_eq!(
                policy.check_bind(Protocol::Udp, address).unwrap(),
                0,
                "{address}"
            );
            assert_eq!(
                policy
                    .check_outbound_source(Protocol::Udp, address)
                    .unwrap(),
                0,
                "{address}"
            );
        }
        assert!(
            policy
                .interface_index(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
                .is_err()
        );
        assert!(
            policy
                .interface_index(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)))
                .is_err()
        );
        // Zero identity is not a declared peer anywhere.
        assert!(matches!(
            policy.check_peer(Protocol::Udp, [0; 32], "8.8.8.8:4000".parse().unwrap()),
            Err(Error::Rpc(crate::RpcFailure::PermissionDenied))
        ));
        // Public DHT targets keep the conservative special-use block list.
        assert!(
            policy
                .check_dht_endpoint("8.8.8.8:6881".parse().unwrap())
                .is_ok()
        );
        for denied in ["100.64.1.3:6881", "10.0.0.1:6881", "8.8.8.8:0"] {
            assert!(
                policy.check_dht_endpoint(denied.parse().unwrap()).is_err(),
                "{denied}"
            );
        }
    }

    #[test]
    fn udp_authority_does_not_wait_for_the_accounting_lock() {
        let policy = policy();
        let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, 4000));
        std::thread::scope(|scope| {
            let guard = policy.lock().unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            let policy = &policy;
            scope.spawn(move || {
                policy.check_peer(Protocol::Udp, [7; 32], endpoint).unwrap();
                policy
                    .check_accept(Protocol::Udp, endpoint, endpoint)
                    .unwrap();
                policy.check_endpoint(Protocol::Udp, endpoint).unwrap();
                tx.send(()).unwrap();
            });
            let result = rx.recv_timeout(Duration::from_secs(2));
            drop(guard);
            result.unwrap();
        });
        policy.close();
        assert!(matches!(
            policy.check_peer(Protocol::Udp, [7; 32], endpoint),
            Err(Error::Transport(TransportError::PolicyClosed))
        ));
    }

    #[test]
    fn direct_policy_failed_peer_check_does_not_charge_bytes() {
        let policy = policy();
        let valid = SocketAddr::from((Ipv4Addr::LOCALHOST, 4000));
        let invalid = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 4000));
        let full_bucket = limits().max_bytes_per_second as usize;
        assert!(matches!(
            policy.check_peer_and_charge_bytes(Protocol::Udp, [0; 32], invalid, full_bucket),
            Err(Error::Rpc(crate::RpcFailure::PermissionDenied))
        ));
        assert!(matches!(
            policy.check_peer_and_charge_bytes(Protocol::Udp, [7; 32], invalid, full_bucket),
            Err(Error::Transport(TransportError::PolicyDatagramDenied))
        ));
        assert_eq!(policy.lock().unwrap().bytes, capacity_bytes(limits()));
        assert!(matches!(
            policy.check_peer_and_charge_bytes(Protocol::Udp, [7; 32], valid, full_bucket + 1),
            Err(Error::Transport(TransportError::PolicyRateLimited))
        ));
        policy
            .check_peer_and_charge_bytes(Protocol::Udp, [7; 32], valid, full_bucket)
            .unwrap();
        assert_eq!(policy.lock().unwrap().bytes, 0);

        policy.close();
        assert!(matches!(
            policy.check_peer_and_charge_bytes(Protocol::Udp, [7; 32], valid, 0),
            Err(Error::Transport(TransportError::PolicyClosed))
        ));
    }

    #[test]
    fn direct_policy_buckets_refill_cap_and_revoke() {
        let tick = Instant::now();
        let policy = self::policy();
        policy
            .charge(10, false, tick)
            .expect("a full bucket holds the whole rate");
        assert!(matches!(
            policy.charge(1, false, tick),
            Err(Error::Transport(TransportError::PolicyRateLimited))
        ));
        policy.charge(2, true, tick).unwrap();
        assert!(matches!(
            policy.charge_datagram_at(0, tick),
            Err(Error::Transport(TransportError::PolicyRateLimited))
        ));
        // One byte per hundred milliseconds at ten bytes per second, and no control credit,
        // because two control objects per second need half a second to refill.
        let later = tick + Duration::from_millis(100);
        policy.charge(1, false, later).unwrap();
        assert!(matches!(
            policy.charge(1, false, later),
            Err(Error::Transport(TransportError::PolicyRateLimited))
        ));

        // A partial send refunds exactly the unsent remainder and nothing more.
        let policy = self::policy();
        let mut send = || Ok(3);
        assert_eq!(
            policy
                .with_write_budget_at(4, tick, &mut send)
                .unwrap()
                .unwrap(),
            3
        );
        // Seven of the ten remaining bytes stay available: the reservation refunded only the
        // byte the syscall did not send.
        policy.charge(7, false, tick).unwrap();
        assert!(matches!(
            policy.charge(1, false, tick),
            Err(Error::Transport(TransportError::PolicyRateLimited))
        ));

        // An over-reported syscall fails closed without crediting the phantom bytes.
        let policy = self::policy();
        let mut over = || Ok(5);
        assert!(matches!(
            policy.with_write_budget_at(4, tick, &mut over),
            Err(Error::Transport(TransportError::PolicyWriteOverflow))
        ));
        assert!(matches!(
            policy.check_alive(),
            Err(Error::Transport(TransportError::PolicyClosed))
        ));

        // A monotonic clock that steps backwards rebases instead of closing the node.
        let policy = super::DirectPolicy::default();
        let ahead = Instant::now() + Duration::from_secs(60);
        policy.charge(1, false, ahead).unwrap();
        policy.charge(1, false, Instant::now()).unwrap();
        assert!(policy.check_alive().is_ok());

        policy.close();
        assert!(matches!(
            policy.charge_control(1),
            Err(Error::Transport(TransportError::PolicyClosed))
        ));
        assert_eq!(policy.limits(), Limits::default());
    }
}
