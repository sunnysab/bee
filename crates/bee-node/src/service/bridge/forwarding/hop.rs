use bee_core::{Error, Result, packet::PacketView};
use std::net::IpAddr;

pub(super) fn decrement(packet: &mut [u8]) -> Result<bool> {
    let ip = PacketView::parse(packet)?;
    let v4 = ip.source().is_ipv4();
    let offset = if v4 { 8 } else { 7 };
    if packet[offset] <= 1 {
        return Ok(false);
    }
    packet[offset] -= 1;
    if v4 {
        let len = usize::from(packet[0] & 15) * 4;
        fix_ipv4(&mut packet[..len]);
    }
    Ok(true)
}

fn fix_ipv4(header: &mut [u8]) {
    header[10..12].fill(0);
    let sum = !tun_rs::checksum(header, 0);
    header[10..12].copy_from_slice(&sum.to_be_bytes());
}

fn pseudo_v6(source: std::net::Ipv6Addr, destination: std::net::Ipv6Addr, len: usize) -> u64 {
    let mut pseudo = [0; 40];
    pseudo[..16].copy_from_slice(&source.octets());
    pseudo[16..32].copy_from_slice(&destination.octets());
    pseudo[32..36].copy_from_slice(&(len as u32).to_be_bytes());
    pseudo[39] = 58;
    u64::from(tun_rs::checksum(&pseudo, 0))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum IcmpError {
    TimeExceeded,
    PacketTooBig,
}

pub(super) fn error_packet(
    kind: IcmpError,
    original: &[u8],
    source: IpAddr,
    destination: IpAddr,
    mtu: usize,
) -> Result<Vec<u8>> {
    let v4 = source.is_ipv4();
    let header = if v4 { 20 } else { 40 };
    let max = mtu.min(if v4 { 576 } else { 1280 });
    let quote = &original[..original.len().min(max - header - 8)];
    let len = header + 8 + quote.len();
    let mut bytes = vec![0; len];
    bytes[header + 8..].copy_from_slice(quote);
    let pseudo = match (source, destination) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            bytes[0] = 0x45;
            bytes[2..4].copy_from_slice(&(len as u16).to_be_bytes());
            bytes[8] = 64;
            bytes[9] = 1;
            bytes[12..16].copy_from_slice(&src.octets());
            bytes[16..20].copy_from_slice(&dst.octets());
            match kind {
                IcmpError::TimeExceeded => bytes[header] = 11,
                IcmpError::PacketTooBig => {
                    bytes[header..header + 2].copy_from_slice(&[3, 4]);
                    bytes[header + 6..header + 8].copy_from_slice(&(mtu as u16).to_be_bytes());
                }
            }
            fix_ipv4(&mut bytes[..header]);
            0
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            bytes[0] = 0x60;
            bytes[4..6].copy_from_slice(&((len - header) as u16).to_be_bytes());
            bytes[6] = 58;
            bytes[7] = 64;
            bytes[8..24].copy_from_slice(&src.octets());
            bytes[24..40].copy_from_slice(&dst.octets());
            match kind {
                IcmpError::TimeExceeded => bytes[header] = 3,
                IcmpError::PacketTooBig => {
                    bytes[header] = 2;
                    bytes[header + 4..header + 8].copy_from_slice(&(mtu as u32).to_be_bytes());
                }
            }
            pseudo_v6(src, dst, len - header)
        }
        _ => return Err(Error::Invalid("PEERING_ICMP_FAMILY_MISMATCH")),
    };
    let sum = !tun_rs::checksum(&bytes[header..], pseudo);
    bytes[header + 2..header + 4].copy_from_slice(&sum.to_be_bytes());
    Ok(bytes)
}

/// 只为转发超时和目标网关的 MTU 差错还原引文，供连接跟踪只读查询。
pub(super) fn quoted_error(ip: PacketView<'_>, bytes: &[u8], mtu: usize) -> Option<Vec<u8>> {
    if ip.is_fragment() || ip.has_ipv4_options() {
        return None;
    }
    let length = if ip.source().is_ipv4() { 20 } else { 40 };
    let body = bytes.get(length..)?;
    let (expected, pseudo) = match (ip.source(), ip.destination(), ip.protocol()) {
        (IpAddr::V4(_), IpAddr::V4(_), 1) => (11, 0),
        (IpAddr::V6(src), IpAddr::V6(dst), 58) => (3, pseudo_v6(src, dst, body.len())),
        _ => return None,
    };
    let reported = match body.get(..2)? {
        [kind, 0] if *kind == expected => None,
        [3, 4] if length == 20 => Some(usize::from(u16::from_be_bytes(
            body.get(6..8)?.try_into().ok()?,
        ))),
        [2, 0] if length == 40 => {
            Some(u32::from_be_bytes(body.get(4..8)?.try_into().ok()?) as usize)
        }
        _ => return None,
    };
    if tun_rs::checksum(body, pseudo) != u16::MAX {
        return None;
    }
    let quote = body.get(8..)?;
    let (declared, protocol, header_len) = match quote.first().copied()? >> 4 {
        4 if length == 20
            && quote.len() >= 28
            && quote[0] == 0x45
            && reported.map_or(quote[8] <= 1, |_| quote[6] & 0x40 != 0) =>
        {
            (
                usize::from(u16::from_be_bytes([quote[2], quote[3]])),
                quote[9],
                20,
            )
        }
        6 if length == 40 && quote.len() >= 48 && (reported.is_some() || quote[7] <= 1) => (
            40 + usize::from(u16::from_be_bytes([quote[4], quote[5]])),
            quote[6],
            40,
        ),
        _ => return None,
    };
    let required = match protocol {
        6 => 20,
        1 | 17 | 58 => 8,
        _ => return None,
    };
    // 过境网关的 TUN 可能比原发成员的小。限制按声明长度补齐时的最大分配。
    let max = mtu.max(bee_wire::DATA_FRAME_MAX);
    if quote.len() < header_len + required || !(quote.len()..=max).contains(&declared) {
        return None;
    }
    let mut quoted = quote.to_vec();
    quoted.resize(declared, 0);
    if let Some(limit) = reported {
        let minimum = if length == 20 { 68 } else { 1280 };
        if !(minimum..declared).contains(&limit)
            || PacketView::parse(&quoted).ok()?.destination() != ip.source()
        {
            return None;
        }
    }
    Some(quoted)
}
