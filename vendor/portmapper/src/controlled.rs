//! Pure checked views of the fixed UDP PCP and NAT-PMP wire subset.
//!
//! These views do not authorize I/O or prove ownership. PCP options, including otherwise valid
//! options, are rejected here; the existing SDK decoder retains its original behavior.

use std::net::{Ipv4Addr, Ipv6Addr};

pub use igd_next::aio::controlled::*;

use crate::{nat_pmp::protocol as pmp, pcp::protocol as pcp};

/// The packet is outside the checked subset or is an unsuccessful response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InspectError {
    /// Invalid, unsupported, or incomplete packet.
    Invalid,
    /// A response reported a nonzero result code.
    NonSuccess,
}

impl std::fmt::Display for InspectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => f.write_str("invalid or unsupported mapping packet"),
            Self::NonSuccess => f.write_str("mapping response reported a non-success result"),
        }
    }
}

impl std::error::Error for InspectError {}

/// Checked PCP request fields. MAP always denotes UDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PcpRequestView {
    /// An ANNOUNCE request.
    Announce {
        /// Client IPv4 address represented as IPv4-mapped IPv6 on the wire.
        client_ip: Ipv4Addr,
    },
    /// A UDP MAP request; suggested values are not confirmed mappings.
    Map {
        /// Client IPv4 address represented as IPv4-mapped IPv6 on the wire.
        client_ip: Ipv4Addr,
        /// Mapping nonce sent by the client.
        nonce: [u8; 12],
        /// Internal UDP port requested for the mapping.
        internal_port: u16,
        /// Suggested external port; zero is a wire value, not authorization.
        suggested_external_port: u16,
        /// Suggested external IPv4 address; unspecified is a wire value, not authorization.
        suggested_external_ip: Ipv4Addr,
        /// Requested lifetime in seconds; zero is representable and does not authorize cleanup.
        lifetime: u32,
    },
}

/// Checked successful PCP response fields. MAP always denotes UDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PcpResponseView {
    /// A successful ANNOUNCE response.
    Announce {
        /// Server epoch in seconds.
        epoch: u32,
    },
    /// A successful UDP MAP response, not proof of ownership or authorization.
    Map {
        /// Mapping nonce returned by the server.
        nonce: [u8; 12],
        /// Internal UDP port returned by the server.
        internal_port: u16,
        /// External port returned by the server; zero is representable, not authorization.
        external_port: u16,
        /// External IPv4 address returned by the server.
        external_ip: Ipv4Addr,
        /// Returned lifetime in seconds; zero is representable and does not authorize cleanup.
        lifetime: u32,
        /// Server epoch in seconds.
        epoch: u32,
    },
}

/// Checked NAT-PMP request fields. MAP always denotes UDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatPmpRequestView {
    /// A request for the gateway's public address.
    ExternalAddress,
    /// A UDP MAP request; suggested values are not confirmed mappings.
    Map {
        /// Internal UDP port requested for the mapping.
        internal_port: u16,
        /// Suggested external port; zero is a wire value, not authorization.
        suggested_external_port: u16,
        /// Requested lifetime in seconds; zero is representable and does not authorize cleanup.
        lifetime: u32,
    },
}

/// Checked successful NAT-PMP response fields. MAP always denotes UDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatPmpResponseView {
    /// A successful public-address response.
    PublicAddress {
        /// Public IPv4 address returned by the server.
        ip: Ipv4Addr,
        /// Server epoch in seconds.
        epoch: u32,
    },
    /// A successful UDP MAP response, not proof of ownership or authorization.
    Map {
        /// Internal UDP port returned by the server.
        internal_port: u16,
        /// External port returned by the server; zero is representable, not authorization.
        external_port: u16,
        /// Returned lifetime in seconds; zero is representable and does not authorize cleanup.
        lifetime: u32,
        /// Server epoch in seconds.
        epoch: u32,
    },
}

fn mapped(addr: Ipv6Addr) -> Result<Ipv4Addr, InspectError> {
    addr.to_ipv4_mapped().ok_or(InspectError::Invalid)
}

fn map_data(buf: &[u8]) -> Result<pcp::MapData, InspectError> {
    if buf.len() != 36 || buf[13..16] != [0; 3] {
        return Err(InspectError::Invalid);
    }
    let data = pcp::MapData::decode(buf).map_err(|_| InspectError::Invalid)?;
    if data.protocol != pcp::MapProtocol::Udp {
        return Err(InspectError::Invalid);
    }
    Ok(data)
}

/// Inspect a fixed-size PCP request without granting authority.
pub fn pcp_request(buf: &[u8]) -> Result<PcpRequestView, InspectError> {
    if buf.len() < 24 || buf[0] != 2 || buf[2..4] != [0; 2] {
        return Err(InspectError::Invalid);
    }
    let lifetime = u32::from_be_bytes(buf[4..8].try_into().map_err(|_| InspectError::Invalid)?);
    let client_ip = mapped(Ipv6Addr::from(
        <[u8; 16]>::try_from(&buf[8..24]).map_err(|_| InspectError::Invalid)?,
    ))?;
    match buf[1] {
        0 if buf.len() == 24 && lifetime == 0 => Ok(PcpRequestView::Announce { client_ip }),
        1 if buf.len() == 60 => {
            let data = map_data(&buf[24..])?;
            if data.local_port == 0 {
                return Err(InspectError::Invalid);
            }
            Ok(PcpRequestView::Map {
                client_ip,
                nonce: data.nonce,
                internal_port: data.local_port,
                suggested_external_port: data.external_port,
                suggested_external_ip: mapped(data.external_address)?,
                lifetime,
            })
        }
        _ => Err(InspectError::Invalid),
    }
}

/// Inspect a fixed-size successful PCP response.
///
/// [`InspectError::NonSuccess`] does not produce a success view. A host adapter must still pass
/// the raw reply to the SDK for its existing error and fallback handling; inspection is not an
/// authorization decision or an instruction to drop the reply.
pub fn pcp_response(buf: &[u8]) -> Result<PcpResponseView, InspectError> {
    if buf.len() < 24
        || buf[0] != 2
        || !matches!(buf[1], 128 | 129)
        || buf[2] != 0
        || buf[12..24] != [0; 12]
    {
        return Err(InspectError::Invalid);
    }
    if buf[3] != 0 {
        return Err(InspectError::NonSuccess);
    }
    if buf.len() != if buf[1] == 128 { 24 } else { 60 } {
        return Err(InspectError::Invalid);
    }
    if buf[1] == 129 {
        map_data(&buf[24..])?;
    }
    let response = pcp::Response::decode(buf).map_err(|_| InspectError::Invalid)?;
    match response.data {
        pcp::OpcodeData::Announce => Ok(PcpResponseView::Announce {
            epoch: response.epoch_time,
        }),
        pcp::OpcodeData::MapData(data) => Ok(PcpResponseView::Map {
            nonce: data.nonce,
            internal_port: data.local_port,
            external_port: data.external_port,
            external_ip: mapped(data.external_address)?,
            lifetime: response.lifetime_seconds,
            epoch: response.epoch_time,
        }),
    }
}

/// Inspect a fixed-size NAT-PMP request without granting authority.
pub fn nat_pmp_request(buf: &[u8]) -> Result<NatPmpRequestView, InspectError> {
    match pmp::Request::inspect(buf).ok_or(InspectError::Invalid)? {
        pmp::Request::ExternalAddress => Ok(NatPmpRequestView::ExternalAddress),
        pmp::Request::Mapping {
            local_port,
            external_port,
            lifetime_seconds,
            ..
        } => Ok(NatPmpRequestView::Map {
            internal_port: local_port,
            suggested_external_port: external_port,
            lifetime: lifetime_seconds,
        }),
    }
}

/// Inspect a fixed-size successful NAT-PMP response.
///
/// [`InspectError::NonSuccess`] does not produce a success view. A host adapter must still pass
/// the raw reply to the SDK for its existing error and fallback handling; inspection is not an
/// authorization decision or an instruction to drop the reply.
pub fn nat_pmp_response(buf: &[u8]) -> Result<NatPmpResponseView, InspectError> {
    if buf.len() < 12 || buf[0] != 0 || !matches!(buf[1], 128 | 129) {
        return Err(InspectError::Invalid);
    }
    if buf[2..4] != [0; 2] {
        return Err(InspectError::NonSuccess);
    }
    if buf.len() != if buf[1] == 128 { 12 } else { 16 } {
        return Err(InspectError::Invalid);
    }
    match pmp::Response::decode(buf).map_err(|_| InspectError::Invalid)? {
        pmp::Response::PublicAddress {
            epoch_time,
            public_ip,
        } => Ok(NatPmpResponseView::PublicAddress {
            ip: public_ip,
            epoch: epoch_time,
        }),
        pmp::Response::PortMap {
            proto: pmp::MapProtocol::Udp,
            epoch_time,
            private_port,
            external_port,
            lifetime_seconds,
        } => Ok(NatPmpResponseView::Map {
            internal_port: private_port,
            external_port,
            lifetime: lifetime_seconds,
            epoch: epoch_time,
        }),
        _ => Err(InspectError::Invalid),
    }
}
