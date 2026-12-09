#![no_main]
//! 覆盖生产用的 IP 与 TUN 解析，不创建设备和会话。
use bee_core::{Result, packet::PacketView};
use bee_path::manager::FlowKey;
use libfuzzer_sys::fuzz_target;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn ip_flow(packet: &[u8]) -> Result<FlowKey> {
    let packet = PacketView::parse(packet)?;
    let transport = packet.tun_transport()?;
    let (source_port, destination_port) = transport.ports().unwrap_or_default();
    Ok(FlowKey {
        source: packet.source(),
        destination: packet.destination(),
        source_port,
        destination_port,
        protocol: transport.protocol(),
    })
}

fn word(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

fn inspect(packet: &[u8]) {
    let tcp = PacketView::parse(packet).and_then(PacketView::tun_tcp);
    let parsed = ip_flow(packet);
    if let Ok(tcp) = tcp {
        let parsed = parsed.as_ref().unwrap();
        assert_eq!(parsed.protocol, tcp.protocol());
        assert_eq!(
            Some((parsed.source_port, parsed.destination_port)),
            tcp.ports()
        );
    }
    if let Ok(view) = PacketView::parse(packet) {
        if let Some(transport) = view.firewall_transport() {
            assert!(!view.is_fragment());
            assert!(transport.ports().is_some() || transport.echo().is_some());
        }
    }
    let Ok(parsed) = parsed else {
        return;
    };
    let v4 = packet[0] >> 4 == 4;
    let offset = if v4 { 20 } else { 40 };
    assert!(packet.len() >= offset);
    if v4 {
        assert_eq!(packet[0], 0x45);
        assert_eq!(usize::from(word(&packet[2..4])), packet.len());
        assert_eq!(word(&packet[6..8]) & 0xbfff, 0);
        assert_eq!(
            parsed.source,
            IpAddr::V4(Ipv4Addr::from(
                <[u8; 4]>::try_from(&packet[12..16]).unwrap()
            ))
        );
        assert_eq!(
            parsed.destination,
            IpAddr::V4(Ipv4Addr::from(
                <[u8; 4]>::try_from(&packet[16..20]).unwrap()
            ))
        );
        assert_eq!(parsed.protocol, packet[9]);
    } else {
        assert_eq!(packet[0] >> 4, 6);
        assert_eq!(40 + usize::from(word(&packet[4..6])), packet.len());
        assert_eq!(
            parsed.source,
            IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[8..24]).unwrap()
            ))
        );
        assert_eq!(
            parsed.destination,
            IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[24..40]).unwrap()
            ))
        );
        assert_eq!(parsed.protocol, packet[6]);
    }
    let payload = &packet[offset..];
    match parsed.protocol {
        6 | 17 => {
            assert_eq!(parsed.source_port, word(payload));
            assert_eq!(parsed.destination_port, word(&payload[2..]));
            assert_ne!(parsed.destination_port, 0);
            if parsed.protocol == 6 {
                assert_ne!(parsed.source_port, 0);
                assert!(payload.len() >= 20);
                assert!((20..=payload.len()).contains(&(usize::from(payload[12] >> 4) * 4)));
            } else {
                assert!(payload.len() >= 8);
                assert_eq!(usize::from(word(&payload[4..])), payload.len());
            }
        }
        1 | 58 => {
            assert_eq!(parsed.protocol, if v4 { 1 } else { 58 });
            assert_eq!((parsed.source_port, parsed.destination_port), (0, 0));
            assert!(payload.len() >= 8);
            let (kind, code) = (payload[0], payload[1]);
            let echo = if v4 { [0, 8] } else { [128, 129] };
            if echo.contains(&kind) {
                assert_eq!(code, 0);
            } else {
                let legal_codes: &[(u8, u8)] = if v4 {
                    &[(3, 15), (11, 1), (12, 2)]
                } else {
                    &[(1, 6), (2, 0), (3, 1), (4, 2)]
                };
                assert!(legal_codes.iter().any(|&(t, max)| t == kind && code <= max));
                let quote = &payload[8..];
                assert!(quote.len() >= offset + 8);
                assert_eq!(quote[0] >> 4, if v4 { 4 } else { 6 });
                if v4 {
                    assert_eq!(quote[0] & 15, 5);
                    assert!(word(&quote[2..]) >= 28);
                } else {
                    assert!(word(&quote[4..]) >= 8);
                }
            }
        }
        _ => panic!("unsupported accepted protocol"),
    }
}

fn packet(v4: bool, protocol: u8, payload: &[u8]) -> Vec<u8> {
    let offset = if v4 { 20 } else { 40 };
    let mut packet = vec![0; offset + payload.len()];
    if v4 {
        packet[0] = 0x45;
        let len = packet.len() as u16;
        packet[2..4].copy_from_slice(&len.to_be_bytes());
        packet[9] = protocol;
        packet[12..16].copy_from_slice(&[172, 29, 1, 1]);
        packet[16..20].copy_from_slice(&[172, 29, 1, 2]);
    } else {
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        packet[6] = protocol;
        packet[23] = 1;
        packet[39] = 2;
    }
    packet[offset..].copy_from_slice(payload);
    packet
}

fn accepted(v4: bool, protocol: u8, payload: &[u8]) -> FlowKey {
    let packet = packet(v4, protocol, payload);
    inspect(&packet);
    ip_flow(&packet).unwrap()
}

fuzz_target!(|data: &[u8]| {
    inspect(data);
    // Structural inputs exercise the successful branches even without a seed corpus.
    // Checksums are intentionally absent: these are parser properties, not kernel admission.
    let bytes = &data[..data.len().min(256)];
    let selector = data.first().copied().unwrap_or(0);
    for v4 in [true, false] {
        let mut udp = vec![0; 8];
        udp[2..4].copy_from_slice(&(u16::from(selector) + 1).to_be_bytes());
        udp.extend_from_slice(bytes);
        let len = udp.len() as u16;
        udp[4..6].copy_from_slice(&len.to_be_bytes());
        assert_eq!(accepted(v4, 17, &udp).source_port, 0);
        udp[..2].copy_from_slice(&(u16::from(selector) + 1).to_be_bytes());
        accepted(v4, 17, &udp);
        let mut malformed = udp.clone();
        malformed[4..6].copy_from_slice(&(len + 1).to_be_bytes());
        assert!(ip_flow(&packet(v4, 17, &malformed)).is_err());
        malformed = udp.clone();
        malformed[2..4].fill(0);
        assert!(ip_flow(&packet(v4, 17, &malformed)).is_err());
        assert!(ip_flow(&packet(v4, 17, &udp[..7])).is_err());

        let mut tcp = vec![0; 20];
        tcp[..4].copy_from_slice(&[0, 1, 0, 2]);
        tcp[12] = 0x50;
        tcp.extend_from_slice(bytes);
        accepted(v4, 6, &tcp);
        tcp[12] = 0;
        assert!(ip_flow(&packet(v4, 6, &tcp)).is_err());

        let protocol = if v4 { 1 } else { 58 };
        for kind in if v4 { [0, 8] } else { [128, 129] } {
            let mut echo = vec![kind, 0, 0, 0, 0, 0, 0, 0];
            echo.extend_from_slice(bytes);
            accepted(v4, protocol, &echo);
            echo[1] = 1;
            assert!(ip_flow(&packet(v4, protocol, &echo)).is_err());
        }
        // An error quotes only the original header and its first eight payload bytes.
        let mut quote = packet(v4, 17, &udp[..8]);
        if v4 {
            quote[2..4].copy_from_slice(&1000u16.to_be_bytes());
        } else {
            quote[4..6].copy_from_slice(&1000u16.to_be_bytes());
        }
        let kinds: &[(u8, u8)] = if v4 {
            &[(3, 15), (11, 1), (12, 2)]
        } else {
            &[(1, 6), (2, 0), (3, 1), (4, 2)]
        };
        for &(kind, max_code) in kinds {
            let mut error = vec![kind, selector % (max_code + 1), 0, 0, 0, 0, 0, 0];
            error.extend_from_slice(&quote);
            accepted(v4, protocol, &error);
            error[1] = max_code + 1;
            assert!(ip_flow(&packet(v4, protocol, &error)).is_err());
            error[1] = 0;
            error.pop();
            assert!(ip_flow(&packet(v4, protocol, &error)).is_err());
        }

        let mut unsupported = packet(v4, 17, &udp);
        if v4 {
            unsupported[0] = 0x46;
            assert!(ip_flow(&unsupported).is_err());
            unsupported[0] = 0x45;
            unsupported[6] = 0x20;
        } else {
            unsupported[6] = 44;
        }
        assert!(ip_flow(&unsupported).is_err());
    }
});
