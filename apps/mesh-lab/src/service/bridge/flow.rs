//! Private member packet parsing shared verbatim with the coverage-guided fuzz target.
use mesh_core::{Error, Result};
use mesh_path::manager::FlowKey;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(super) fn tcp_flow(packet: &[u8]) -> Result<FlowKey> {
    mesh_core::session::validate_ip(packet)?;
    let (source, destination, offset) = if packet[0] >> 4 == 4 {
        if packet[0] & 15 != 5
            || packet[9] != 6
            || u16::from_be_bytes([packet[6], packet[7]]) & 0xbfff != 0
        {
            return Err(Error::Invalid("SERVICE_INNER_TCP_ONLY"));
        }
        (
            IpAddr::V4(Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15],
            )),
            IpAddr::V4(Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            )),
            20,
        )
    } else {
        if packet[6] != 6 {
            return Err(Error::Invalid("SERVICE_INNER_TCP_ONLY"));
        }
        (
            IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[8..24]).expect("validated header"),
            )),
            IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[24..40]).expect("validated header"),
            )),
            40,
        )
    };
    if packet.len() < offset + 20 {
        return Err(Error::Invalid("SERVICE_TCP_TRUNCATED"));
    }
    let header = usize::from(packet[offset + 12] >> 4) * 4;
    if header < 20 || offset + header > packet.len() {
        return Err(Error::Invalid("SERVICE_TCP_HEADER"));
    }
    let source_port = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    let destination_port = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
    if source_port == 0 || destination_port == 0 {
        return Err(Error::Invalid("SERVICE_TCP_PORT"));
    }
    Ok(FlowKey {
        source,
        destination,
        source_port,
        destination_port,
        protocol: 6,
    })
}
pub(super) fn ip_flow(packet: &[u8]) -> Result<FlowKey> {
    mesh_core::session::validate_ip(packet)?;
    let v4 = packet[0] >> 4 == 4;
    let (source, destination, offset, protocol) = if v4 {
        if packet[0] & 15 != 5 || u16::from_be_bytes([packet[6], packet[7]]) & 0xbfff != 0 {
            return Err(Error::Invalid("SERVICE_IP_HEADER"));
        }
        (
            IpAddr::V4(Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15],
            )),
            IpAddr::V4(Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            )),
            20,
            packet[9],
        )
    } else {
        (
            IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[8..24]).expect("validated header"),
            )),
            IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[24..40]).expect("validated header"),
            )),
            40,
            packet[6],
        )
    };
    if protocol == 6 {
        return tcp_flow(packet);
    }
    let payload = &packet[offset..];
    if payload.len() < 8 {
        return Err(Error::Invalid("SERVICE_IP_PAYLOAD"));
    }
    let (source_port, destination_port) = if protocol == 17 {
        let source_port = u16::from_be_bytes([payload[0], payload[1]]);
        let destination_port = u16::from_be_bytes([payload[2], payload[3]]);
        if destination_port == 0
            || usize::from(u16::from_be_bytes([payload[4], payload[5]])) != payload.len()
        {
            return Err(Error::Invalid("SERVICE_UDP_HEADER"));
        }
        (source_port, destination_port)
    } else if (v4 && protocol == 1) || (!v4 && protocol == 58) {
        validate_icmp(payload, v4)?;
        (0, 0)
    } else {
        return Err(Error::Invalid("SERVICE_IP_PROTOCOL"));
    };
    Ok(FlowKey {
        source,
        destination,
        source_port,
        destination_port,
        protocol,
    })
}

fn validate_icmp(payload: &[u8], v4: bool) -> Result<()> {
    let kind = payload[0];
    let code = payload[1];
    let echo = if v4 {
        matches!(kind, 0 | 8) && code == 0
    } else {
        matches!(kind, 128 | 129) && code == 0
    };
    if echo {
        return Ok(());
    }
    let valid = if v4 {
        match kind {
            3 => code <= 15 && payload[4..6] == [0, 0] && (code == 4 || payload[6..8] == [0, 0]),
            11 => code <= 1 && payload[4..8] == [0, 0, 0, 0],
            12 => code <= 2 && payload[5..8] == [0, 0, 0],
            _ => false,
        }
    } else {
        match kind {
            1 => code <= 6 && payload[4..8] == [0, 0, 0, 0],
            2 => code == 0,
            3 => code <= 1 && payload[4..8] == [0, 0, 0, 0],
            4 => code <= 2,
            _ => false,
        }
    };
    if !valid {
        return Err(Error::Invalid("SERVICE_ICMP_HEADER"));
    }
    // Error quotes may contain only the beginning of the original packet.
    // Their addresses never establish the sender's identity or permissions.
    let quote = &payload[8..];
    let valid_quote = if v4 {
        quote.len() >= 28
            && quote[0] == 0x45
            && usize::from(u16::from_be_bytes([quote[2], quote[3]])) >= 28
    } else {
        quote.len() >= 48 && quote[0] >> 4 == 6 && u16::from_be_bytes([quote[4], quote[5]]) >= 8
    };
    if !valid_quote {
        return Err(Error::Invalid("SERVICE_ICMP_QUOTE"));
    }
    Ok(())
}
