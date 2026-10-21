//! Pure MTU budget and Packetizer (ADR-0006 Type=2 fragmentation).
//!
//! No Session, Counter or I/O state lives here: the caller reserves a Counter
//! group and passes its first Counter as `fragment_id`.
use crate::session::validate_ip;
use crate::transport::TransportKind;
use crate::{Error, Result};
use mesh_wire::fragment::{self, FragmentHeader};
use mesh_wire::{DATA_PREFIX as WHOLE_PREFIX, HEADER_LEN as DATA_HEADER_LEN, TAG_LEN};
use std::net::SocketAddr;

/// Per-hop HopTag appended by the relaying layer.
const HOP_TAG_LEN: usize = 16;
/// Unproven links and paths use this budget; it is the floor for every path.
const MIN_BUDGET: usize = 1200;
/// Local absolute DATA ceiling (IPv4 MTU 1500 basic UDP payload).
const MAX_BUDGET: usize = 1472;
const IPV4_UDP_OVERHEAD: usize = 28;
const IPV6_UDP_OVERHEAD: usize = 48;

/// UDP payload budget for a verified link MTU, excluding outer UDP/IP overhead.
///
/// The underlay address family must be stated by the caller; the inner packet
/// family is never inferred from it.
pub fn udp_budget(mtu: usize, ipv6: bool) -> Result<usize> {
    let overhead = if ipv6 {
        IPV6_UDP_OVERHEAD
    } else {
        IPV4_UDP_OVERHEAD
    };
    let budget = mtu.saturating_sub(overhead).min(MAX_BUDGET);
    if budget < MIN_BUDGET {
        return Err(Error::Invalid("MTU_TOO_SMALL"));
    }
    Ok(budget)
}

/// Mesh Frame budget for one actual egress tuple.
///
/// The family comes from the real socket addresses via `is_ipv6`, so an IPv4-mapped IPv6 endpoint
/// keeps its 48B overhead and is never canonicalized into an IPv4 authorization. UDP reuses
/// `udp_budget` and falls back to the unproven 1200B default. TCP/TLS is a byte stream that may
/// span segments: the kernel owns TCP PMTU and TLS record splitting, so no fixed header is
/// subtracted and the existing 1472B Frame ceiling stays; only a declared link below the 1200B
/// floor is refused. A declared MTU is never needed to reach 1472 on a stream, and never lowers it.
pub fn frame_budget(
    mtu: Option<usize>,
    local: SocketAddr,
    remote: SocketAddr,
    kind: TransportKind,
) -> Result<usize> {
    let ipv6 = local.is_ipv6();
    if ipv6 != remote.is_ipv6()
        || ipv6 != matches!(kind, TransportKind::Udp6 | TransportKind::TcpTls6)
    {
        return Err(Error::Invalid("SOCKET_FAMILY_MISMATCH"));
    }
    match (kind, mtu) {
        (TransportKind::Udp4 | TransportKind::Udp6, Some(mtu)) => udp_budget(mtu, ipv6),
        (TransportKind::Udp4 | TransportKind::Udp6, None) => Ok(MIN_BUDGET),
        // A declared link below the floor is refused instead of pretended usable.
        (TransportKind::TcpTls4 | TransportKind::TcpTls6, Some(mtu)) if mtu < MIN_BUDGET => {
            Err(Error::Invalid("MTU_TOO_SMALL"))
        }
        (TransportKind::TcpTls4 | TransportKind::TcpTls6, _) => Ok(MAX_BUDGET),
    }
}

/// Splits one validated IP packet into `(prefix, body)` entries for encryption.
///
/// A packet that fits stays a whole Type=1 (`0x11`) packet; otherwise every
/// entry is a Type=2 (`0x12`) pre-encryption fragment payload. The returned
/// byte is the complete DATA prefix, not a low type nibble.
pub fn packetize(
    packet: &[u8],
    frame_budget: usize,
    hop_auth: bool,
    fragment_id: u64,
) -> Result<Vec<(u8, Vec<u8>)>> {
    validate_ip(packet)?;
    if packet.len() > fragment::MAX_PACKET_LEN {
        return Err(Error::Invalid("IP_TOO_LONG"));
    }
    if !(MIN_BUDGET..=MAX_BUDGET).contains(&frame_budget) {
        return Err(Error::Invalid("BAD_FRAME_BUDGET"));
    }
    let overhead = DATA_HEADER_LEN + TAG_LEN + if hop_auth { HOP_TAG_LEN } else { 0 };
    if packet.len() + overhead <= frame_budget {
        return Ok(vec![(WHOLE_PREFIX, packet.to_vec())]);
    }
    // The 1200B floor keeps this at 1144 or more, so it can never be zero.
    let chunk_max = frame_budget - overhead - fragment::HEADER_LEN;
    let count = packet.len().div_ceil(chunk_max);
    // Unreachable below the 1200B budget floor and the 65535B packet cap; a hard bound.
    if count > fragment::MAX_FRAGMENTS {
        return Err(Error::Invalid("TOO_MANY_FRAGMENTS"));
    }
    let total = u16::try_from(packet.len()).map_err(|_| Error::Invalid("IP_TOO_LONG"))?;
    let mut out = Vec::with_capacity(count);
    for (index, chunk) in packet.chunks(chunk_max).enumerate() {
        let offset = u16::try_from(index * chunk_max).map_err(|_| Error::Invalid("IP_TOO_LONG"))?;
        let payload = FragmentHeader {
            id: fragment_id,
            total,
            offset,
        }
        .encode(chunk)?;
        out.push((fragment::DATA_PREFIX, payload));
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
                Err(Error::Invalid("MTU_TOO_SMALL"))
            ));
        }
    }

    #[test]
    fn frame_budget_follows_the_real_socket_family_and_kind() {
        let v4: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let v6: SocketAddr = "[::1]:9".parse().unwrap();
        // Real IPv6 socket, so 48B overhead: the mapped form is not an IPv4 authorization.
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:9".parse().unwrap();
        assert!(mapped.is_ipv6());
        use TransportKind::{TcpTls4, TcpTls6, Udp4, Udp6};
        assert_eq!(frame_budget(Some(1500), v4, v4, Udp4).unwrap(), 1472);
        assert_eq!(frame_budget(Some(1500), v6, v6, Udp6).unwrap(), 1452);
        assert_eq!(
            frame_budget(Some(1500), mapped, mapped, Udp6).unwrap(),
            1452
        );
        assert_eq!(frame_budget(None, v4, v4, Udp4).unwrap(), 1200);
        assert_eq!(frame_budget(None, v6, v6, Udp6).unwrap(), 1200);
        // A stream keeps the Frame ceiling; a declaration below the floor is the only refusal.
        for mtu in [None, Some(1500), Some(9000)] {
            assert_eq!(frame_budget(mtu, v4, v4, TcpTls4).unwrap(), 1472);
            assert_eq!(frame_budget(mtu, v6, v6, TcpTls6).unwrap(), 1472);
        }
        for kind in [Udp4, Udp6, TcpTls4, TcpTls6] {
            let (same, other) = if matches!(kind, Udp4 | TcpTls4) {
                (v4, v6)
            } else {
                (v6, v4)
            };
            for (local, remote) in [(same, other), (other, same)] {
                assert!(matches!(
                    frame_budget(Some(1500), local, remote, kind),
                    Err(Error::Invalid("SOCKET_FAMILY_MISMATCH"))
                ));
            }
        }
        for (kind, address) in [(Udp4, v4), (Udp6, v6)] {
            assert!(matches!(
                frame_budget(Some(1199), address, address, kind),
                Err(Error::Invalid("MTU_TOO_SMALL"))
            ));
        }
        assert!(matches!(
            frame_budget(Some(0), v4, v4, TcpTls4),
            Err(Error::Invalid("MTU_TOO_SMALL"))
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
            assert_eq!(
                12 + payload.len() + 16 + 16,
                if index == 0 { 1200 } else { 192 }
            );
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

        // ADR-0006 default 1200B budget with HopAuth: 1156 is one exact 1200B frame.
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
            Err(Error::Invalid("IP_TOO_LONG"))
        ));
        let packet = ip6(1280);
        for budget in [0, 1199, 1473, usize::MAX] {
            assert!(matches!(
                packetize(&packet, budget, true, 0),
                Err(Error::Invalid("BAD_FRAME_BUDGET"))
            ));
        }
    }

    #[test]
    fn smallest_ipv4_packet_stays_whole() {
        let packet = ip4(20);
        assert_eq!(
            packetize(&packet, 1200, true, 3).unwrap(),
            vec![(0x11, packet)]
        );
    }
}
