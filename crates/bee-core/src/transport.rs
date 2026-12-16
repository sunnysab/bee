//! Local transport contracts. These types are not wire encodings or membership credentials.
use crate::{EpochId, NetworkId, NodeId, PathId};
use std::net::{IpAddr, SocketAddr};

pub type NeighborId = NodeId;
pub type TransportPathId = u64;

/// 一个成员最多配置的本地监听地址数。
pub const MAX_BIND_ADDRESSES: usize = 8;
/// 每个引导或邻居最多配置的候选端点数量。
pub const MAX_NEIGHBOR_ENDPOINTS: usize = 4;

/// Whether `ip` is an address a transport may name as a target.
///
/// Unspecified, multicast, IPv4 limited broadcast and IPv6 multicast are refused; loopback,
/// private, shared (CGNAT) and global unicast are all accepted. This is an address *shape*
/// check, not a reachability or authorization decision: policies, allowlists and the
/// Cookie/Noise/READY gates stay separate requirements.
///
/// An IPv4-mapped IPv6 address is canonicalised first, so `::ffff:0.0.0.0` is the IPv4 wildcard
/// and `::ffff:224.0.0.1` the IPv4 group it really names. Skipping that step would classify every
/// mapped alias as an ordinary IPv6 unicast address.
pub fn is_unicast_ip(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(ip) => !ip.is_broadcast(),
        IpAddr::V6(_) => true,
    }
}

/// Whether `addr` may be used as a unicast transport target: a [`is_unicast_ip`] address and a
/// non-zero port. Neither side of a tuple may be a wildcard, which is why port 0 is refused.
pub fn is_unicast_target(addr: SocketAddr) -> bool {
    addr.port() != 0 && is_unicast_ip(addr.ip())
}

/// Whether `ip` belongs to the IPv4 shared address space, `100.64.0.0/10` (RFC 6598).
///
/// The block is neither private nor globally routable: carriers translate it, so an address
/// from it says nothing about which peer is reachable. Callers that must distinguish a local
/// NAT from a public endpoint share this one definition.
pub fn is_shared_address_space(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [first, second, ..] = ip.octets();
            first == 100 && (64..=127).contains(&second)
        }
        IpAddr::V6(_) => false,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TransportKind {
    Udp4,
    Udp6,
    Tcp4,
    Tcp6,
}

impl TransportKind {
    /// 路径计数、遥测快照和控制接口共用的传输顺序。
    pub const NAMES: [&'static str; 4] = ["udp4", "udp6", "tcp4", "tcp6"];

    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Udp4, Self::Udp6, Self::Tcp4, Self::Tcp6]
            .into_iter()
            .find(|kind| kind.name() == name)
    }

    pub const fn index(self) -> usize {
        match self {
            Self::Udp4 => 0,
            Self::Udp6 => 1,
            Self::Tcp4 => 2,
            Self::Tcp6 => 3,
        }
    }

    pub const fn name(self) -> &'static str {
        Self::NAMES[self.index()]
    }
}

/// Observations never imply reachability, PATH_READY, or authorization.
/// Times are local monotonic milliseconds; socket IDs are stable within one process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub id: TransportPathId,
    pub network: NetworkId,
    pub peer: NeighborId,
    pub local_interface: u32,
    pub socket: u32,
    pub transport: TransportKind,
    pub local_addr: SocketAddr,
    pub remote_addr: SocketAddr,
    /// Our mapped address observed independently, not a verified peer destination.
    pub observed_external_addr: Option<SocketAddr>,
    pub observed_at: u64,
    pub expires_at: u64,
}

/// Transport state only; bee-path remains the owner of overlay/Label state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathState {
    Candidate,
    Challenged,
    Validated,
    Active,
    Rejected,
}

/// Local pending context for existing signed PATH_PROBE/ACK; never serialized as a new frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathChallenge {
    pub id: PathId,
    pub candidate_id: u32,
    pub transport: TransportPathId,
    pub generation: u64,
    pub network: NetworkId,
    pub peer: NeighborId,
    pub path: PathId,
    pub path_generation: u32,
    pub label: u16,
    pub hop_epoch: EpochId,
    pub socket: u32,
    pub local_addr: SocketAddr,
    pub remote_addr: SocketAddr,
    pub token: PathId,
    pub expires_at: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn unicast_ip_accepts_usable_addresses_and_refuses_wildcards() {
        for accepted in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
        ] {
            assert!(is_unicast_ip(accepted), "{accepted}");
        }
        for refused in [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::BROADCAST),
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)),
        ] {
            assert!(!is_unicast_ip(refused), "{refused}");
        }
    }

    #[test]
    fn mapped_ipv4_aliases_keep_their_ipv4_shape() {
        // A mapped alias is the IPv4 address it names, so a mapped wildcard, broadcast or group
        // is refused exactly like its native form.
        for refused in [
            "::ffff:0.0.0.0",
            "::ffff:255.255.255.255",
            "::ffff:224.0.0.1",
        ] {
            let ip: IpAddr = refused.parse().unwrap();
            assert!(!is_unicast_ip(ip), "{ip}");
            assert!(!is_unicast_target(SocketAddr::new(ip, 4000)), "{ip}");
        }
        // A mapped ordinary address stays admissible, because it names one.
        for accepted in ["::ffff:127.0.0.1", "::ffff:8.8.8.8"] {
            let ip: IpAddr = accepted.parse().unwrap();
            assert!(is_unicast_ip(ip), "{ip}");
            assert!(is_unicast_target(SocketAddr::new(ip, 4000)), "{ip}");
        }
    }

    #[test]
    fn unicast_target_refuses_port_zero_but_accepts_loopback() {
        assert!(is_unicast_target(SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            47817
        ))));
        assert!(is_unicast_target("8.8.8.8:6881".parse().unwrap()));
        assert!(!is_unicast_target(SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            0
        ))));
        assert!(!is_unicast_target(SocketAddr::from((
            Ipv4Addr::UNSPECIFIED,
            1
        ))));
        assert!(!is_unicast_target(SocketAddr::from((
            Ipv4Addr::BROADCAST,
            1
        ))));
        assert!(!is_unicast_target(SocketAddr::from((
            Ipv6Addr::UNSPECIFIED,
            1
        ))));
    }

    #[test]
    fn shared_address_space_is_exactly_the_cgnat_block() {
        for ip in ["100.64.0.0", "100.64.1.2", "100.127.255.255"] {
            assert!(is_shared_address_space(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "100.63.255.255",
            "100.128.0.0",
            "10.0.0.1",
            "192.168.1.1",
            "8.8.8.8",
            "::ffff:100.64.1.2",
            "fd00::1",
        ] {
            // The mapped form is canonicalized to IPv4 and stays inside the block.
            let expected = ip == "::ffff:100.64.1.2";
            assert_eq!(
                is_shared_address_space(ip.parse().unwrap()),
                expected,
                "{ip}"
            );
        }
    }
}
