//! Pure MTU budget and Packetizer (ADR-0006 Type=2 fragmentation).
//!
//! No Session, Counter or I/O state lives here: the caller reserves a Counter
//! group and passes its first Counter as `fragment_id`.
use crate::session::validate_ip;
use crate::transport::TransportKind;
use crate::{DecodeError, Error, PathError, Result};
use bee_wire::fragment::{self, FragmentHeader};
use bee_wire::{
    DATA_FRAME_MAX, DATA_FRAME_MIN, DATA_PREFIX as WHOLE_PREFIX, HEADER_LEN as DATA_HEADER_LEN, HOP_TAG_LEN, TAG_LEN,
};
use std::net::SocketAddr;

/// IPv6 最低 MTU，也是出口未知时的回退值，并非内部 IP 包的固定上限。
pub const DEFAULT_INNER_MTU: usize = 1280;

const IPV4_UDP_OVERHEAD: usize = 28;
const IPV6_UDP_OVERHEAD: usize = 48;

/// Mesh DATA 整帧相对内层 IP 包的固定开销（含 HopAuth 标签）。
pub const MESH_DATA_OVERHEAD: usize = DATA_HEADER_LEN + TAG_LEN + HOP_TAG_LEN;
/// 隐私中继 `PRT1`/`PRI1` 相对内层 RLT1 的固定开销。
pub use crate::peering::privacy_relay::RELAY_TRANSPORT_OVERHEAD as PRIVACY_RELAY_TRANSPORT_OVERHEAD;
/// 关系 `RLT1` 帧相对内层明文的固定开销。
pub use crate::peering::relation_link::RELATION_TRANSPORT_OVERHEAD;
/// 经关系会话再经隐私中继承载内层 IP 包时的完整固定开销。
pub const PRIVACY_RELAY_INNER_OVERHEAD: usize = RELATION_TRANSPORT_OVERHEAD + PRIVACY_RELAY_TRANSPORT_OVERHEAD;

/// 外层 IP/UDP 头开销；调用方必须按真实 socket 地址族选择。
pub fn inner_udp_overhead(ipv6: bool) -> usize {
    if ipv6 { IPV6_UDP_OVERHEAD } else { IPV4_UDP_OVERHEAD }
}

/// 一个非分片封装帧在保留固定开销后还能承载的内层 IP 长度。
/// 低于 DATA 最小帧长的预算不构成可用路径。
pub fn inner_ip_budget(frame_budget: usize, overhead: usize) -> Option<usize> {
    (frame_budget >= DATA_FRAME_MIN).then(|| frame_budget.saturating_sub(overhead))
}

/// 按指定的非分片封装开销计算外网 IP 的可用内层 IP 上限。
pub fn inner_ip_mtu_with_overhead(egresses: impl IntoIterator<Item = (usize, bool)>, overhead: usize) -> Option<usize> {
    egresses
        .into_iter()
        .map(|(mtu, ipv6)| udp_payload_limit(mtu, ipv6))
        .filter_map(|budget| inner_ip_budget(budget, overhead))
        .min()
}

/// Maximum Mesh UDP payload implied by an outer IP MTU, even below the DATA floor.
pub fn udp_payload_limit(mtu: usize, ipv6: bool) -> usize {
    let overhead = if ipv6 { IPV6_UDP_OVERHEAD } else { IPV4_UDP_OVERHEAD };
    mtu.saturating_sub(overhead).min(DATA_FRAME_MAX)
}

/// 根据合规 UDP 出口计算无需分片的内部 IP 包长度上限。
///
/// 每项为链路 MTU 和外层地址族（`true` 表示 IPv6）。不足 DATA 最小帧长的
/// 出口不参与计算；没有合规出口时返回 `None`。结果不应用 IPv6 设备 MTU 下限。
pub fn inner_ip_mtu(egresses: impl IntoIterator<Item = (usize, bool)>) -> Option<usize> {
    inner_ip_mtu_with_overhead(egresses, MESH_DATA_OVERHEAD)
}

/// UDP payload budget for a verified link MTU, excluding outer UDP/IP overhead.
///
/// The underlay address family must be stated by the caller; the inner packet
/// family is never inferred from it.
pub fn udp_budget(mtu: usize, ipv6: bool) -> Result<usize> {
    let budget = udp_payload_limit(mtu, ipv6);
    if budget < DATA_FRAME_MIN {
        return Err(Error::Transport(crate::TransportError::MtuTooSmall));
    }
    Ok(budget)
}

/// Mesh Frame budget for one actual egress tuple.
///
/// The family comes from the real socket addresses via `is_ipv6`, so an IPv4-mapped IPv6 endpoint
/// keeps its 48B overhead and is never canonicalized into an IPv4 authorization. UDP reuses
/// `udp_budget` and falls back to the unproven 1200B default. TCP/TCP is a byte stream that may
/// span segments: the kernel owns TCP PMTU and TCP record splitting, so no fixed header is
/// subtracted and the existing 1472B Frame ceiling stays; only a declared link below the 1200B
/// floor is refused. A declared MTU is never needed to reach 1472 on a stream, and never lowers it.
pub fn frame_budget(mtu: Option<usize>, local: SocketAddr, remote: SocketAddr, kind: TransportKind) -> Result<usize> {
    let ipv6 = local.is_ipv6();
    if ipv6 != remote.is_ipv6() || ipv6 != matches!(kind, TransportKind::Udp6 | TransportKind::Tcp6) {
        return Err(Error::Path(PathError::SocketFamilyMismatch));
    }
    match (kind, mtu) {
        (TransportKind::Udp4 | TransportKind::Udp6, Some(mtu)) => udp_budget(mtu, ipv6),
        (TransportKind::Udp4 | TransportKind::Udp6, None) => Ok(DATA_FRAME_MIN),
        // A declared link below the floor is refused instead of pretended usable.
        (TransportKind::Tcp4 | TransportKind::Tcp6, Some(mtu)) if mtu < DATA_FRAME_MIN => {
            Err(Error::Transport(crate::TransportError::MtuTooSmall))
        }
        (TransportKind::Tcp4 | TransportKind::Tcp6, _) => Ok(DATA_FRAME_MAX),
    }
}

struct Split {
    chunk_max: usize,
    count: usize,
    total: u16,
}

fn split_layout(packet: &[u8], frame_budget: usize, hop_auth: bool) -> Result<Option<Split>> {
    validate_ip(packet)?;
    if packet.len() > fragment::MAX_PACKET_LEN {
        return Err(DecodeError::OutOfRange {
            field: "IP packet length",
            actual: packet.len() as u64,
        }
        .into());
    }
    if !(DATA_FRAME_MIN..=DATA_FRAME_MAX).contains(&frame_budget) {
        return Err(DecodeError::OutOfRange {
            field: "frame budget",
            actual: frame_budget as u64,
        }
        .into());
    }
    let overhead = DATA_HEADER_LEN + TAG_LEN + if hop_auth { HOP_TAG_LEN } else { 0 };
    if packet.len() + overhead <= frame_budget {
        return Ok(None);
    }
    // The DATA frame floor keeps this at 1144 or more, so it can never be zero.
    let chunk_max = frame_budget - overhead - fragment::HEADER_LEN;
    let count = packet.len().div_ceil(chunk_max);
    // Unreachable below the DATA frame floor and the 65535B packet cap; a hard bound.
    if count > fragment::MAX_FRAGMENTS {
        return Err(DecodeError::OutOfRange {
            field: "fragment count",
            actual: count as u64,
        }
        .into());
    }
    let total = u16::try_from(packet.len()).map_err(|_| DecodeError::OutOfRange {
        field: "IP packet length",
        actual: packet.len() as u64,
    })?;
    Ok(Some(Split {
        chunk_max,
        count,
        total,
    }))
}

/// Splits one validated IP packet into `(prefix, body)` entries for encryption.
///
/// A packet that fits stays a whole Type=1 (`0x11`) packet; otherwise every
/// entry is a Type=2 (`0x12`) pre-encryption fragment payload. The returned
/// byte is the complete DATA prefix, not a low type nibble.
pub fn packetize(packet: &[u8], frame_budget: usize, hop_auth: bool, fragment_id: u64) -> Result<Vec<(u8, Vec<u8>)>> {
    let Some(split) = split_layout(packet, frame_budget, hop_auth)? else {
        return Ok(vec![(WHOLE_PREFIX, packet.to_vec())]);
    };
    let mut out = Vec::with_capacity(split.count);
    for (index, chunk) in packet.chunks(split.chunk_max).enumerate() {
        let offset = u16::try_from(index * split.chunk_max).map_err(|_| DecodeError::OutOfRange {
            field: "fragment offset",
            actual: (index * split.chunk_max) as u64,
        })?;
        let payload = FragmentHeader {
            id: fragment_id,
            total: split.total,
            offset,
        }
        .encode(chunk)?;
        out.push((fragment::DATA_PREFIX, payload));
    }
    Ok(out)
}

/// 构建带 DATA 帧头预留空间的分片帧，供 Session 直接原地加密和追加标签。
pub(crate) fn packetize_for_seal(
    packet: &[u8],
    frame_budget: usize,
    hop_auth: bool,
    fragment_id: u64,
) -> Result<Vec<(u8, Vec<u8>)>> {
    let Some(split) = split_layout(packet, frame_budget, hop_auth)? else {
        let capacity = DATA_HEADER_LEN + packet.len() + TAG_LEN + if hop_auth { HOP_TAG_LEN } else { 0 };
        let mut frame = Vec::with_capacity(capacity);
        frame.resize(DATA_HEADER_LEN, 0);
        frame.extend_from_slice(packet);
        return Ok(vec![(WHOLE_PREFIX, frame)]);
    };
    let reserve = DATA_HEADER_LEN + TAG_LEN + if hop_auth { HOP_TAG_LEN } else { 0 };
    let mut out = Vec::with_capacity(split.count);
    for (index, chunk) in packet.chunks(split.chunk_max).enumerate() {
        let offset = u16::try_from(index * split.chunk_max).map_err(|_| DecodeError::OutOfRange {
            field: "fragment offset",
            actual: (index * split.chunk_max) as u64,
        })?;
        let mut frame = Vec::with_capacity(reserve + fragment::HEADER_LEN + chunk.len());
        frame.resize(DATA_HEADER_LEN, 0);
        frame.extend_from_slice(&fragment_id.to_be_bytes());
        frame.extend_from_slice(&split.total.to_be_bytes());
        frame.extend_from_slice(&offset.to_be_bytes());
        frame.extend_from_slice(chunk);
        out.push((fragment::DATA_PREFIX, frame));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a complete IPv6 packet of exactly `len` bytes.
    fn ip6(len: usize) -> Vec<u8> {
        let mut packet = vec![0x2a; len];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&u16::try_from(len - 40).unwrap().to_be_bytes());
        packet
    }
    fn ip4(len: usize) -> Vec<u8> {
        let mut packet = vec![0x2a; len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
        packet
    }

    #[test]
    fn udp_budget_subtracts_underlay_headers_and_caps_at_1472() {
        assert_eq!(udp_budget(1500, false).unwrap(), 1472);
        assert_eq!(udp_budget(1500, true).unwrap(), 1452);
        assert_eq!(udp_budget(1280, false).unwrap(), 1252);
        assert_eq!(udp_budget(1280, true).unwrap(), 1232);
        assert_eq!(udp_budget(1228, false).unwrap(), 1200);
        assert_eq!(udp_budget(1248, true).unwrap(), 1200);
        assert_eq!(udp_budget(9000, false).unwrap(), 1472);
        assert_eq!(udp_budget(9000, true).unwrap(), 1472);
        for (mtu, ipv6, budget) in [(1227usize, false, 1199), (1247, true, 1199), (0, false, 0)] {
            assert_eq!(mtu.saturating_sub(if ipv6 { 48 } else { 28 }), budget);
            assert!(matches!(
                udp_budget(mtu, ipv6),
                Err(Error::Transport(crate::TransportError::MtuTooSmall))
            ));
        }
    }

    #[test]
    fn inner_ip_mtu_uses_eligible_udp_egresses() {
        assert_eq!(inner_ip_mtu([(1500, false)]), Some(1428));
        assert_eq!(inner_ip_mtu([(1500, false), (1500, true)]), Some(1408));
        assert_eq!(inner_ip_mtu([(1492, false)]), Some(1420));
        assert_eq!(inner_ip_mtu([(1280, true)]), Some(1188));
        assert_eq!(inner_ip_mtu([(0, false), (1, true)]), None);
        assert_eq!(inner_ip_mtu([]), None);
        assert_eq!(inner_ip_mtu([(0, false), (1500, true)]), Some(1408));
        assert_eq!(inner_ip_mtu([(usize::MAX, false)]), Some(1428));
    }

    #[test]
    fn frame_budget_follows_the_real_socket_family_and_kind() {
        let v4: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let v6: SocketAddr = "[::1]:9".parse().unwrap();
        // Real IPv6 socket, so 48B overhead: the mapped form is not an IPv4 authorization.
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:9".parse().unwrap();
        assert!(mapped.is_ipv6());
        use TransportKind::{Tcp4, Tcp6, Udp4, Udp6};
        assert_eq!(frame_budget(Some(1500), v4, v4, Udp4).unwrap(), 1472);
        assert_eq!(frame_budget(Some(1500), v6, v6, Udp6).unwrap(), 1452);
        assert_eq!(frame_budget(Some(1500), mapped, mapped, Udp6).unwrap(), 1452);
        assert_eq!(frame_budget(None, v4, v4, Udp4).unwrap(), 1200);
        assert_eq!(frame_budget(None, v6, v6, Udp6).unwrap(), 1200);
        // A stream keeps the Frame ceiling; a declaration below the floor is the only refusal.
        for mtu in [None, Some(1500), Some(9000)] {
            assert_eq!(frame_budget(mtu, v4, v4, Tcp4).unwrap(), 1472);
            assert_eq!(frame_budget(mtu, v6, v6, Tcp6).unwrap(), 1472);
        }
        for kind in [Udp4, Udp6, Tcp4, Tcp6] {
            let (same, other) = if matches!(kind, Udp4 | Tcp4) {
                (v4, v6)
            } else {
                (v6, v4)
            };
            for (local, remote) in [(same, other), (other, same)] {
                assert!(matches!(
                    frame_budget(Some(1500), local, remote, kind),
                    Err(Error::Path(PathError::SocketFamilyMismatch))
                ));
            }
        }
        for (kind, address) in [(Udp4, v4), (Udp6, v6)] {
            assert!(matches!(
                frame_budget(Some(1199), address, address, kind),
                Err(Error::Transport(crate::TransportError::MtuTooSmall))
            ));
        }
        assert!(matches!(
            frame_budget(Some(0), v4, v4, Tcp4),
            Err(Error::Transport(crate::TransportError::MtuTooSmall))
        ));
    }

    #[test]
    fn ipv6_1280_on_1200_budget_is_two_fragments() {
        let packet = ip6(1280);
        let out = packetize(&packet, 1200, true, 0).unwrap();
        assert_eq!(out.len(), 2);
        // ADR-0006: 1144 + 136 chunk bytes, whole frames 1200B and 192B.
        for (index, (prefix, payload)) in out.iter().enumerate() {
            assert_eq!(*prefix, 0x12);
            let (header, chunk) = FragmentHeader::decode(payload).unwrap();
            assert_eq!(header.id, 0);
            assert_eq!(header.total, 1280);
            assert_eq!(header.offset, if index == 0 { 0 } else { 1144 });
            assert_eq!(chunk.len(), if index == 0 { 1144 } else { 136 });
            assert_eq!(12 + payload.len() + 16 + 16, if index == 0 { 1200 } else { 192 });
            assert_eq!(&packet[header.offset as usize..][..chunk.len()], chunk);
        }
    }

    #[test]
    fn ipv6_1280_on_1452_budget_is_one_packet() {
        for hop_auth in [true, false] {
            let packet = ip6(1280);
            let out = packetize(&packet, 1452, hop_auth, 7).unwrap();
            assert_eq!(out, vec![(0x11, packet.clone())]);
        }
    }

    #[test]
    fn budget_boundary_splits_on_one_extra_byte() {
        // 1452 - 44 = 1408 is the largest single frame with HopAuth.
        let exact = ip6(1408);
        assert_eq!(packetize(&exact, 1452, true, 1).unwrap().len(), 1);
        let over = ip6(1409);
        let out = packetize(&over, 1452, true, 1).unwrap();
        assert_eq!(out.len(), 2);
        assert!(out.iter().all(|(prefix, _)| *prefix == 0x12));
        let first = FragmentHeader::decode(&out[0].1).unwrap();
        assert_eq!((first.0.offset, first.1.len()), (0, 1396));

        // Without HopAuth the same budget fits 1424 bytes.
        let exact = ip6(1424);
        assert_eq!(packetize(&exact, 1452, false, 1).unwrap().len(), 1);
        assert_eq!(packetize(&ip6(1425), 1452, false, 1).unwrap().len(), 2);

        // 1200B 下限预算加 HopAuth：1156 字节恰好装入单个 DATA 帧。
        let exact = ip6(1156);
        assert_eq!(packetize(&exact, 1200, true, 0).unwrap().len(), 1);
        let split = packetize(&ip6(1157), 1200, true, 0).unwrap();
        assert_eq!(split.len(), 2);
        assert_eq!(FragmentHeader::decode(&split[0].1).unwrap().1.len(), 1144);
        assert_eq!(FragmentHeader::decode(&split[1].1).unwrap().1.len(), 13);
    }

    #[test]
    fn rejects_invalid_empty_and_oversized_input() {
        for packet in [vec![], vec![0x45; 19], vec![0x60; 39], vec![0xff; 64]] {
            assert!(packetize(&packet, 1200, false, 0).is_err());
        }
        let mut bad_len = ip4(64);
        bad_len[2] = 1;
        assert!(packetize(&bad_len, 1200, false, 0).is_err());
        // A jumbogram-length IPv6 with a legal length field must still be refused.
        let huge = ip6(65575);
        assert!(matches!(
            packetize(&huge, 1472, false, 0),
            Err(Error::Decode(DecodeError::OutOfRange {
                field: "IP packet length",
                ..
            }))
        ));
        let packet = ip6(1280);
        for budget in [0, 1199, 1473, usize::MAX] {
            assert!(matches!(
                packetize(&packet, budget, true, 0),
                Err(Error::Decode(DecodeError::OutOfRange {
                    field: "frame budget",
                    ..
                }))
            ));
        }
    }

    #[test]
    fn smallest_ipv4_packet_stays_whole() {
        let packet = ip4(20);
        assert_eq!(packetize(&packet, 1200, true, 3).unwrap(), vec![(0x11, packet)]);
    }
}
