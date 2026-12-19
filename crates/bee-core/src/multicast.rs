//! 三层组播、广播与成员控制报文的安全分类。
//!
//! 这里只依赖完整 IP 数据报本身，不读取任何邻居、授权或接口状态。解析失败的候选返回
//! `None`，由调用方按原拒绝路径处理；通过分类也不产生任何成员资格或转发权限。
use crate::packet::AddressFamily;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub mod authorization;
pub mod lease;
pub mod membership;
pub mod protection;

pub const IPPROTO_IGMP: u8 = 2;
pub const IPPROTO_ICMPV6: u8 = 58;
const IPV6_HOP_BY_HOP: u8 = 0;
const IPV6_ROUTING: u8 = 43;
const IPV6_DESTINATION_OPTIONS: u8 = 60;
const IPV6_FRAGMENT: u8 = 44;
const MLD_MIN_LEN: usize = 8;
const MAX_IPV6_EXTENSIONS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MembershipKind {
    Igmp,
    Mld,
}

/// TUN 读到的本机成员控制候选。`payload` 从 IGMP 或 ICMPv6 头开始，完整记录与来源
/// 过滤语义由成员模块继续校验。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MembershipCandidate<'a> {
    pub kind: MembershipKind,
    pub family: AddressFamily,
    pub source: IpAddr,
    pub destination: IpAddr,
    pub payload: &'a [u8],
    pub ipv4_router_alert: bool,
    pub ipv6_hop_by_hop: bool,
}

pub fn is_multicast(ip: IpAddr) -> bool {
    ip.is_multicast()
}

pub fn is_link_local_multicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.octets()[0] == 224 && ip.octets()[1] == 0 && ip.octets()[2] == 0,
        IpAddr::V6(ip) => ip.segments()[0] & 0xff0f == 0xff02,
    }
}

/// RFC 2644 的有向广播只由明确前缀和实际地址位判定，调用方须排除 `/31`、`/32`。
pub fn is_subnet_broadcast(address: Ipv4Addr, prefix_len: u8) -> Option<bool> {
    if prefix_len >= 31 {
        return None;
    }
    let bits = u32::from(address);
    let host_mask = u32::MAX >> prefix_len;
    Some(bits & host_mask == host_mask)
}

pub fn is_limited_broadcast(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(ip) if ip == Ipv4Addr::BROADCAST)
}

fn ipv4_router_alert(options: &[u8]) -> Option<bool> {
    let mut index = 0;
    let mut found = false;
    while index < options.len() {
        match options[index] {
            0 => index += 1,
            1 => index += 1,
            _ => {
                let kind = options[index];
                let len = usize::from(*options.get(index + 1)?);
                if len < 2 {
                    return None;
                }
                let end = index.checked_add(len)?;
                let data = options.get(index + 2..end)?;
                if kind == 148 && len == 4 && data == [0, 0] {
                    found = true;
                }
                index = end;
            }
        }
    }
    Some(found)
}

fn ipv4(bytes: &[u8]) -> Option<MembershipCandidate<'_>> {
    if bytes.len() < 20 || bytes[0] >> 4 != 4 {
        return None;
    }
    let header_len = usize::from(bytes[0] & 15) * 4;
    if !(20..=bytes.len()).contains(&header_len)
        || usize::from(u16::from_be_bytes([bytes[2], bytes[3]])) != bytes.len()
    {
        return None;
    }
    let fragment = u16::from_be_bytes([bytes[6], bytes[7]]);
    if fragment & 0x3fff != 0 || bytes[9] != IPPROTO_IGMP {
        return None;
    }
    let destination = Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]);
    if !destination.is_multicast() {
        return None;
    }
    let router_alert = ipv4_router_alert(&bytes[20..header_len])?;
    let payload = &bytes[header_len..];
    if payload.is_empty() {
        return None;
    }
    Some(MembershipCandidate {
        kind: MembershipKind::Igmp,
        family: AddressFamily::V4,
        source: Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]).into(),
        destination: destination.into(),
        payload,
        ipv4_router_alert: router_alert,
        ipv6_hop_by_hop: false,
    })
}

fn ipv6(bytes: &[u8]) -> Option<MembershipCandidate<'_>> {
    if bytes.len() < 40 || bytes[0] >> 4 != 6 {
        return None;
    }
    if usize::from(u16::from_be_bytes([bytes[4], bytes[5]])) != bytes.len() - 40 {
        return None;
    }
    let destination = Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[24..40]).ok()?);
    if !destination.is_multicast() {
        return None;
    }
    let mut protocol = bytes[6];
    let mut offset = 40;
    let mut hop_by_hop = false;
    for _ in 0..MAX_IPV6_EXTENSIONS {
        if protocol == IPPROTO_ICMPV6 {
            break;
        }
        if protocol == IPV6_FRAGMENT {
            return None;
        }
        if !matches!(
            protocol,
            IPV6_HOP_BY_HOP | IPV6_ROUTING | IPV6_DESTINATION_OPTIONS
        ) {
            return None;
        }
        let header = bytes.get(offset..offset + 2)?;
        let length = (usize::from(header[1]) + 1) * 8;
        let extension = bytes.get(offset..offset + length)?;
        if protocol == IPV6_HOP_BY_HOP {
            hop_by_hop = true;
        }
        protocol = extension[0];
        offset = offset.checked_add(length)?;
    }
    if protocol != IPPROTO_ICMPV6 {
        return None;
    }
    let payload = bytes.get(offset..)?;
    if payload.len() < MLD_MIN_LEN || !matches!(payload[0], 130..=132 | 143) {
        return None;
    }
    Some(MembershipCandidate {
        kind: MembershipKind::Mld,
        family: AddressFamily::V6,
        source: Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[8..24]).ok()?).into(),
        destination: destination.into(),
        payload,
        ipv4_router_alert: false,
        ipv6_hop_by_hop: hop_by_hop,
    })
}

/// 识别 IPv4 IGMP 和 IPv6 MLD（含 Hop-by-Hop 扩展头）候选；不改写数据，也不放宽
/// [`crate::packet::PacketView::tun_transport`] 对普通业务流的严格限制。
pub fn membership_candidate(bytes: &[u8]) -> Option<MembershipCandidate<'_>> {
    match bytes.first().map(|byte| byte >> 4) {
        Some(4) => ipv4(bytes),
        Some(6) => ipv6(bytes),
        _ => None,
    }
}
