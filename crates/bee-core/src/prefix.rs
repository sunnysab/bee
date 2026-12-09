//! 与业务规则无关的 IPv4 和 IPv6 网络前缀。

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// 主机位全为零的网络前缀，按地址、前缀长度依次排序。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Prefix {
    addr: IpAddr,
    len: u8,
}

impl Prefix {
    /// 长度超出地址位数或主机位非零时返回 `None`。
    pub fn new(addr: IpAddr, len: u8) -> Option<Self> {
        (len <= address_bits(addr) && Self::covering(addr, len).addr == addr)
            .then_some(Self { addr, len })
    }

    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    pub fn prefix_len(&self) -> u8 {
        self.len
    }

    pub fn is_default(&self) -> bool {
        self.len == 0
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.addr.is_ipv4() == ip.is_ipv4() && *self == Self::covering(ip, self.len)
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        self.covers(other) || other.covers(self)
    }

    /// `other` 与 `self` 同属一个地址族，且其中每个地址均属于 `self`。
    pub fn covers(&self, other: &Self) -> bool {
        self.len <= other.len && self.contains(other.addr)
    }

    /// 清除主机位。调用方提供该地址族允许的前缀长度。
    pub(crate) const fn covering(addr: IpAddr, len: u8) -> Self {
        assert!(len <= address_bits(addr));
        let addr = match (addr, len) {
            (IpAddr::V4(_), 0) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            (IpAddr::V6(_), 0) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            (IpAddr::V4(ip), _) => {
                IpAddr::V4(Ipv4Addr::from_bits(ip.to_bits() & (u32::MAX << (32 - len))))
            }
            (IpAddr::V6(ip), _) => IpAddr::V6(Ipv6Addr::from_bits(
                ip.to_bits() & (u128::MAX << (128 - len)),
            )),
        };
        Self { addr, len }
    }
}

pub(crate) const fn address_bits(ip: IpAddr) -> u8 {
    if ip.is_ipv4() { 32 } else { 128 }
}

impl fmt::Display for Prefix {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.addr, self.len)
    }
}
