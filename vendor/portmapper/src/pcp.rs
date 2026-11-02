//! Definitions and utilities to interact with a PCP server.

use std::{
    net::{Ipv4Addr, SocketAddrV4},
    num::NonZeroU16,
    time::Duration,
};

use n0_error::{e, stack_error};
use rand::Rng;
use tracing::{debug, trace};

use crate::{
    Protocol,
    binding::{self, GatewayBinding},
    defaults::PCP_RECV_TIMEOUT as RECV_TIMEOUT,
    mapping::{MappingInfo, MappingProtocol},
};

pub(crate) mod protocol;

/// Wire response decoder exposed for out-of-tree fuzzing only; not a stable API.
#[doc(hidden)]
pub use protocol::Response as PcpResponse;

/// Use the recommended port mapping lifetime for PMP, which is 2 hours. See
/// <https://datatracker.ietf.org/doc/html/rfc6886#section-3.3>
const MAPPING_REQUESTED_LIFETIME_SECONDS: u32 = 60 * 60;

/// A mapping successfully registered with a PCP server.
#[derive(derive_more::Debug, Clone)]
pub struct Mapping {
    /// Protocol for this mapping.
    protocol: protocol::MapProtocol,
    /// Local ip used to create this mapping.
    local_ip: Ipv4Addr,
    /// Local port used to create this mapping.
    local_port: NonZeroU16,
    /// Gateway address used to registered this mapping.
    gateway: Ipv4Addr,
    /// External port of the mapping.
    external_port: NonZeroU16,
    /// External address of the mapping.
    external_address: Ipv4Addr,
    /// Allowed time for this mapping as informed by the server.
    lifetime_seconds: u32,
    /// The nonce of the mapping, used for modifications with the PCP server, for example releasing
    /// the mapping.
    #[debug(skip)]
    nonce: [u8; 12],
    /// Trusted egress the mapping was created through, `None` for the default route.
    binding: Option<GatewayBinding>,
    io_factory: Option<std::sync::Arc<dyn igd_next::aio::controlled::Factory>>,
    mapping_scope: Option<u64>,
}

#[allow(missing_docs)]
#[stack_error(derive, add_meta, from_sources)]
#[non_exhaustive]
pub enum Error {
    #[error("received nonce does not match sent request")]
    NonceMissmatch {},
    #[error("received mapping does not match the requested protocol")]
    ProtocolMissmatch {},
    #[error("received mapping is for a local port that does not match the requested one")]
    PortMissmatch {},
    #[error("received 0 external port for mapping")]
    ZeroExternalPort {},
    #[error("server granted a mapping with a zero lifetime")]
    ZeroLifetime {},
    #[error("received external address is not ipv4")]
    NotIpv4 {},
    #[error("received an announce response for a map request")]
    InvalidAnnounce {},
    #[error("IO error during PCP")]
    Io {
        #[error(std_err)]
        source: std::io::Error,
    },
    #[error("Protocol error during PCP")]
    Protocol { source: protocol::Error },
}

impl super::mapping::PortMapped for Mapping {
    fn external(&self) -> (Ipv4Addr, NonZeroU16) {
        (self.external_address, self.external_port)
    }

    fn half_lifetime(&self) -> Duration {
        Duration::from_secs((self.lifetime_seconds / 2).into())
    }
}

fn map_protocol(protocol: Protocol) -> protocol::MapProtocol {
    match protocol {
        Protocol::Udp => protocol::MapProtocol::Udp,
        Protocol::Tcp => protocol::MapProtocol::Tcp,
    }
}

fn transport(protocol: protocol::MapProtocol) -> Protocol {
    match protocol {
        protocol::MapProtocol::Udp => Protocol::Udp,
        protocol::MapProtocol::Tcp => Protocol::Tcp,
    }
}

impl Mapping {
    /// Attempt to registered a new mapping with the PCP server on the provided gateway.
    pub async fn new(
        protocol: Protocol,
        local_ip: Ipv4Addr,
        local_port: NonZeroU16,
        gateway: Ipv4Addr,
        preferred_external_address: Option<(Ipv4Addr, NonZeroU16)>,
        binding: Option<&GatewayBinding>,
        guard: Option<&crate::RequestGuard>,
    ) -> Result<Self, Error> {
        let mut nonce = [0u8; 12];
        rand::rng().fill_bytes(&mut nonce);

        Self::map(
            nonce,
            map_protocol(protocol),
            local_ip,
            local_port,
            gateway,
            preferred_external_address,
            crate::RequestContext { binding, guard },
        )
        .await
    }

    /// Renews this mapping before the server drops it.
    ///
    /// The nonce is reused, so the server extends the same mapping instead of creating a second
    /// one that a release would leave behind.
    pub(crate) async fn renew(
        &self,
        binding: Option<&GatewayBinding>,
        guard: Option<&crate::RequestGuard>,
    ) -> Result<Self, Error> {
        if let Some(factory) = &self.io_factory
            && (binding != self.binding.as_ref()
                || !guard
                    .and_then(|g| g.io())
                    .is_some_and(|io| std::sync::Arc::ptr_eq(io, factory)))
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "renewal lost controlled I/O",
            )
            .into());
        }
        Self::map(
            self.nonce,
            self.protocol,
            self.local_ip,
            self.local_port,
            self.gateway,
            Some((self.external_address, self.external_port)),
            crate::RequestContext { binding, guard },
        )
        .await
    }

    async fn map(
        nonce: [u8; 12],
        protocol: protocol::MapProtocol,
        local_ip: Ipv4Addr,
        local_port: NonZeroU16,
        gateway: Ipv4Addr,
        preferred_external_address: Option<(Ipv4Addr, NonZeroU16)>,
        request: crate::RequestContext<'_>,
    ) -> Result<Self, Error> {
        let crate::RequestContext { binding, guard } = request;
        crate::check_request(binding, guard)?;
        binding::check(binding, local_ip, gateway)?;

        // create the socket and send the request
        let socket = binding::request_udp(
            binding,
            local_ip,
            guard.and_then(|g| g.io()).map(|f| f.as_ref()),
            igd_next::aio::controlled::Protocol::Pcp,
            igd_next::aio::controlled::Purpose::Live,
        )?;
        socket.connect((gateway, protocol::SERVER_PORT).into())?;

        let (requested_address, requested_port) = match preferred_external_address {
            Some((ip, port)) => (Some(ip), Some(port.into())),
            None => (None, None),
        };

        let req = protocol::Request::mapping(
            nonce,
            protocol,
            local_port.into(),
            local_ip,
            requested_port,
            requested_address,
            MAPPING_REQUESTED_LIFETIME_SECONDS,
        );

        crate::check_request(binding, guard)?;
        socket.send(&req.encode()).await?;

        // wait for the response and decode it
        let mut buffer = vec![0; protocol::Response::MAX_SIZE];
        let read = tokio::time::timeout(RECV_TIMEOUT, socket.recv(&mut buffer))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "read timeout".to_string())
            })??;
        let response = protocol::Response::decode(&buffer[..read])?;

        // verify that the response is correct and matches the request
        let protocol::Response {
            lifetime_seconds,
            epoch_time: _,
            data,
        } = response;

        // a zero lifetime would turn every renewal into a no-op
        if lifetime_seconds == 0 {
            return Err(e!(Error::ZeroLifetime));
        }

        match data {
            protocol::OpcodeData::MapData(map_data) => {
                let protocol::MapData {
                    nonce: received_nonce,
                    protocol: received_protocol,
                    local_port: received_local_port,
                    external_port,
                    external_address,
                } = map_data;

                if nonce != received_nonce {
                    return Err(e!(Error::NonceMissmatch));
                }

                if received_protocol != protocol {
                    return Err(e!(Error::ProtocolMissmatch));
                }

                let sent_port: u16 = local_port.into();
                if received_local_port != sent_port {
                    return Err(e!(Error::PortMissmatch));
                }
                let external_port = external_port
                    .try_into()
                    .map_err(|_| e!(Error::ZeroExternalPort))?;

                let external_address = external_address
                    .to_ipv4_mapped()
                    .ok_or(e!(Error::NotIpv4))?;

                Ok(Mapping {
                    protocol: received_protocol,
                    external_port,
                    external_address,
                    lifetime_seconds,
                    nonce,
                    local_ip,
                    local_port,
                    gateway,
                    binding: binding.cloned(),
                    io_factory: guard.and_then(|g| g.io()).cloned(),
                    mapping_scope: socket.mapping_scope(),
                })
            }
            protocol::OpcodeData::Announce => Err(e!(Error::InvalidAnnounce)),
        }
    }

    pub async fn release(self, binding: Option<&GatewayBinding>) -> Result<(), Error> {
        let Mapping {
            protocol,
            nonce,
            local_ip,
            local_port,
            gateway,
            external_port,
            binding: owned_binding,
            io_factory,
            mapping_scope,
            ..
        } = self;

        if io_factory.is_some() && binding != owned_binding.as_ref() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "cleanup binding does not match the owned lease",
            )
            .into());
        }
        binding::check(binding, local_ip, gateway)?;

        // create the socket and send the request
        let socket = binding::request_udp_scoped(
            binding,
            local_ip,
            io_factory.as_deref(),
            igd_next::aio::controlled::Protocol::Pcp,
            igd_next::aio::controlled::Purpose::Cleanup {
                internal_port: local_port.get(),
                external_port: external_port.get(),
                nonce: Some(nonce),
            },
            mapping_scope,
        )?;
        socket.connect((gateway, protocol::SERVER_PORT).into())?;

        let local_port = local_port.into();
        let req = protocol::Request::mapping(nonce, protocol, local_port, local_ip, None, None, 0);

        socket.send(&req.encode()).await?;

        // mapping deletion is a notification, no point in waiting for the response
        Ok(())
    }

    pub(crate) fn mapping_scope(&self) -> Option<u64> {
        self.mapping_scope
    }

    /// What is known about this mapping.
    pub(crate) fn info(&self) -> MappingInfo {
        MappingInfo {
            protocol: MappingProtocol::Pcp,
            transport: transport(self.protocol),
            local: SocketAddrV4::new(self.local_ip, self.local_port.into()),
            external: SocketAddrV4::new(self.external_address, self.external_port.into()),
            lease: Some(Duration::from_secs(self.lifetime_seconds.into())),
            gateway_binding: self.binding.clone(),
        }
    }
}

/// Probes the local gateway for PCP support.
pub async fn probe_available(
    local_ip: Ipv4Addr,
    gateway: Ipv4Addr,
    binding: Option<&GatewayBinding>,
    guard: Option<&crate::RequestGuard>,
) -> Result<(), Error> {
    match probe_available_fallible(local_ip, gateway, binding, guard).await {
        Ok(response) => {
            trace!("probe response: {response:?}");
            let protocol::Response {
                lifetime_seconds: _,
                epoch_time: _,
                data,
            } = response;
            match data {
                protocol::OpcodeData::Announce => Ok(()),
                _ => {
                    debug!("server returned an unexpected response type for probe");
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "unexpected PCP probe response",
                    )
                    .into())
                }
            }
        }
        Err(e) => {
            debug!("probe failed: {e}");
            Err(e)
        }
    }
}

async fn probe_available_fallible(
    local_ip: Ipv4Addr,
    gateway: Ipv4Addr,
    binding: Option<&GatewayBinding>,
    guard: Option<&crate::RequestGuard>,
) -> Result<protocol::Response, Error> {
    crate::check_request(binding, guard)?;
    binding::check(binding, local_ip, gateway)?;

    // create the socket and send the request
    let socket = binding::request_udp(
        binding,
        local_ip,
        guard.and_then(|g| g.io()).map(|f| f.as_ref()),
        igd_next::aio::controlled::Protocol::Pcp,
        igd_next::aio::controlled::Purpose::Live,
    )?;
    socket.connect((gateway, protocol::SERVER_PORT).into())?;
    let req = protocol::Request::announce(local_ip.to_ipv6_mapped());
    crate::check_request(binding, guard)?;
    socket.send(&req.encode()).await?;

    // wait for the response and decode it
    let mut buffer = vec![0; protocol::Response::MAX_SIZE];
    let read = tokio::time::timeout(RECV_TIMEOUT, socket.recv(&mut buffer))
        .await
        .map_err(|_| {
            e!(
                Error::Io,
                std::io::Error::new(std::io::ErrorKind::TimedOut, "read timeout".to_string())
            )
        })??;
    let response = protocol::Response::decode(&buffer[..read])?;

    Ok(response)
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// Builds a mapping without talking to a server.
    ///
    /// A PCP map response payload cannot be re-encoded outside this module, so renewal and
    /// release are tested from a mapping with a known nonce instead.
    pub(crate) fn mapping(
        protocol: Protocol,
        local_ip: Ipv4Addr,
        local_port: NonZeroU16,
        gateway: Ipv4Addr,
        nonce: [u8; 12],
        binding: Option<GatewayBinding>,
    ) -> super::Mapping {
        Mapping {
            protocol: map_protocol(protocol),
            local_ip,
            local_port,
            gateway,
            external_port: NonZeroU16::new(4242).expect("4242 is not zero"),
            external_address: Ipv4Addr::new(203, 0, 113, 7),
            lifetime_seconds: 60,
            nonce,
            binding,
            io_factory: None,
            mapping_scope: None,
        }
    }
}
