//! Definitions and utilities to interact with a NAT-PMP server.

use std::{
    net::{Ipv4Addr, SocketAddrV4},
    num::NonZeroU16,
    time::Duration,
};

use n0_error::{e, stack_error};
use tracing::{debug, trace};

use self::protocol::{MapProtocol, Request, Response};
use crate::{
    Protocol,
    binding::{self, GatewayBinding},
    defaults::NAT_PMP_RECV_TIMEOUT as RECV_TIMEOUT,
    mapping::{MappingInfo, MappingProtocol},
};

pub(crate) mod protocol;

/// Wire response decoder exposed for out-of-tree fuzzing only; not a stable API.
#[doc(hidden)]
pub use protocol::Response as NatPmpResponse;

/// Recommended lifetime is 2 hours. See [RFC 6886 Requesting a
/// Mapping](https://datatracker.ietf.org/doc/html/rfc6886#section-3.3).
const MAPPING_REQUESTED_LIFETIME_SECONDS: u32 = 60 * 60 * 2;

/// A mapping successfully registered with a NAT-PMP server.
#[derive(Debug, Clone)]
pub struct Mapping {
    /// Transport this mapping was requested for.
    protocol: MapProtocol,
    /// Local ip used to create this mapping.
    local_ip: Ipv4Addr,
    /// Local port used to create this mapping.
    local_port: NonZeroU16,
    /// Gateway address used to registered this mapping.
    gateway: Ipv4Addr,
    /// External port of the mapping.
    external_port: NonZeroU16,
    /// External address of the mapping.
    external_addr: Ipv4Addr,
    /// Allowed time for this mapping as informed by the server.
    lifetime_seconds: u32,
    /// Trusted egress the mapping was created through, `None` for the default route.
    binding: Option<GatewayBinding>,
    io_factory: Option<std::sync::Arc<dyn igd_next::aio::controlled::Factory>>,
    mapping_scope: Option<u64>,
}

#[allow(missing_docs)]
#[stack_error(derive, add_meta, from_sources)]
#[non_exhaustive]
pub enum Error {
    #[error("server returned unexpected response for mapping request")]
    UnexpectedServerResponse {},
    #[error("received 0 port from server as external port")]
    ZeroExternalPort {},
    #[error("server granted a mapping with a zero lifetime")]
    ZeroLifetime {},
    #[error(transparent)]
    Io {
        #[error(std_err)]
        source: std::io::Error,
    },
    #[error(transparent)]
    Protocol { source: protocol::Error },
    #[error("address lookup failed after the mapping changed")]
    LeaseUncertain {
        #[error(std_err)]
        source: Box<Error>,
    },
}

impl super::mapping::PortMapped for Mapping {
    fn external(&self) -> (Ipv4Addr, NonZeroU16) {
        (self.external_addr, self.external_port)
    }

    fn half_lifetime(&self) -> Duration {
        Duration::from_secs((self.lifetime_seconds / 2).into())
    }
}

fn map_protocol(protocol: Protocol) -> MapProtocol {
    match protocol {
        Protocol::Udp => MapProtocol::Udp,
        Protocol::Tcp => MapProtocol::Tcp,
    }
}

fn transport(protocol: MapProtocol) -> Protocol {
    match protocol {
        MapProtocol::Udp => Protocol::Udp,
        MapProtocol::Tcp => Protocol::Tcp,
    }
}

pub(crate) type Pending = std::sync::Arc<std::sync::Mutex<Option<Mapping>>>;

impl Mapping {
    /// Attempt to register a new mapping with the NAT-PMP server on the provided gateway.
    #[cfg(test)]
    pub async fn new(
        protocol: Protocol,
        local_ip: Ipv4Addr,
        local_port: NonZeroU16,
        gateway: Ipv4Addr,
        external_port: Option<NonZeroU16>,
        binding: Option<&GatewayBinding>,
        guard: Option<&crate::RequestGuard>,
    ) -> Result<Self, Error> {
        Self::new_with_pending(
            protocol,
            local_ip,
            local_port,
            gateway,
            external_port,
            crate::RequestContext { binding, guard },
            None,
        )
        .await
    }

    pub(crate) async fn new_with_pending(
        protocol: Protocol,
        local_ip: Ipv4Addr,
        local_port: NonZeroU16,
        gateway: Ipv4Addr,
        external_port: Option<NonZeroU16>,
        request: crate::RequestContext<'_>,
        pending: Option<&Pending>,
    ) -> Result<Self, Error> {
        Self::map(
            map_protocol(protocol),
            local_ip,
            local_port,
            gateway,
            external_port,
            request,
            pending,
        )
        .await
        .map_err(|error| match error {
            Error::LeaseUncertain { source, .. } => *source,
            error => error,
        })
    }

    /// Renews this mapping before the server drops it, keeping the transport it was created with.
    #[cfg(test)]
    pub(crate) async fn renew(
        &self,
        binding: Option<&GatewayBinding>,
        guard: Option<&crate::RequestGuard>,
    ) -> Result<Self, Error> {
        self.renew_with_pending(crate::RequestContext { binding, guard }, None)
            .await
    }

    pub(crate) async fn renew_with_pending(
        &self,
        request: crate::RequestContext<'_>,
        pending: Option<&Pending>,
    ) -> Result<Self, Error> {
        let crate::RequestContext { binding, guard } = request;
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
            self.protocol,
            self.local_ip,
            self.local_port,
            self.gateway,
            Some(self.external_port),
            request,
            pending,
        )
        .await
    }

    async fn map(
        proto: MapProtocol,
        local_ip: Ipv4Addr,
        local_port: NonZeroU16,
        gateway: Ipv4Addr,
        external_port: Option<NonZeroU16>,
        request: crate::RequestContext<'_>,
        pending: Option<&Pending>,
    ) -> Result<Self, Error> {
        let crate::RequestContext { binding, guard } = request;
        crate::check_request(binding, guard)?;
        binding::check(binding, local_ip, gateway)?;

        // create the socket and send the request
        let socket = binding::request_udp(
            binding,
            local_ip,
            guard.and_then(|g| g.io()).map(|f| f.as_ref()),
            igd_next::aio::controlled::Protocol::NatPmp,
            igd_next::aio::controlled::Purpose::Live,
        )?;
        socket.connect((gateway, protocol::SERVER_PORT).into())?;

        let req = Request::Mapping {
            proto,
            local_port: local_port.into(),
            external_port: external_port.map(Into::into).unwrap_or_default(),
            lifetime_seconds: MAPPING_REQUESTED_LIFETIME_SECONDS,
        };

        crate::check_request(binding, guard)?;
        socket.send(&req.encode()).await?;

        // wait for the response and decode it
        let mut buffer = vec![0; Response::MAX_SIZE];
        let read = tokio::time::timeout(RECV_TIMEOUT, socket.recv(&mut buffer))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "read timeout".to_string())
            })??;
        let response = Response::decode(&buffer[..read])?;

        let (external_port, lifetime_seconds) = match response {
            Response::PortMap {
                proto: proto_rcvd,
                epoch_time: _,
                private_port,
                external_port,
                lifetime_seconds,
            } if private_port == Into::<u16>::into(local_port) && proto == proto_rcvd => {
                (external_port, lifetime_seconds)
            }
            _ => return Err(e!(Error::UnexpectedServerResponse)),
        };

        // a zero lifetime would turn every renewal into a no-op
        if lifetime_seconds == 0 {
            return Err(e!(Error::ZeroLifetime));
        }

        let external_port = external_port
            .try_into()
            .map_err(|_| e!(Error::ZeroExternalPort))?;

        // Keep the confirmed lease available for cleanup throughout the address lookup.
        let mut owned = Self {
            protocol: proto,
            local_ip,
            local_port,
            gateway,
            external_port,
            external_addr: Ipv4Addr::UNSPECIFIED,
            lifetime_seconds,
            binding: binding.cloned(),
            io_factory: guard.and_then(|g| g.io()).cloned(),
            mapping_scope: socket.mapping_scope(),
        };
        if let Some(pending) = pending {
            let stored = match pending.lock() {
                Ok(mut slot) if slot.is_none() => {
                    *slot = Some(owned.clone());
                    true
                }
                _ => false,
            };
            if !stored {
                tracing::warn!("failed to retain confirmed NAT-PMP mapping");
                // The Service must withdraw publication before attempting cleanup.
                return Err(e!(Error::LeaseUncertain {
                    source: Box::new(Error::from(std::io::Error::other(
                        "provisional mapping slot unavailable"
                    )))
                }));
            }
        }
        let address: Result<Ipv4Addr, Error> = async {
            crate::check_request(binding, guard)?;
            socket.send(&Request::ExternalAddress.encode()).await?;

            let mut buffer = vec![0; Response::MAX_SIZE];
            let read = tokio::time::timeout(RECV_TIMEOUT, socket.recv(&mut buffer))
                .await
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "read timeout"))??;
            match Response::decode(&buffer[..read])? {
                Response::PublicAddress { public_ip, .. } => Ok(public_ip),
                _ => Err(e!(Error::UnexpectedServerResponse)),
            }
        }
        .await;

        match address {
            Ok(address) => {
                owned.external_addr = address;
                Ok(owned)
            }
            Err(error) => {
                if pending.is_none() {
                    // Direct calls have no Service publication or handoff slot.
                    let _ =
                        tokio::time::timeout(crate::RELEASE_TIMEOUT, owned.release(binding)).await;
                }
                Err(e!(Error::LeaseUncertain {
                    source: Box::new(error)
                }))
            }
        }
    }

    /// Releases the mapping.
    pub(crate) async fn release(self, binding: Option<&GatewayBinding>) -> Result<(), Error> {
        // A client requests explicit deletion of a mapping by sending a message to the NAT gateway
        // requesting the mapping, with the Requested Lifetime in Seconds set to zero. The
        // Suggested External Port MUST be set to zero by the client on sending

        let Mapping {
            protocol,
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
            igd_next::aio::controlled::Protocol::NatPmp,
            igd_next::aio::controlled::Purpose::Cleanup {
                internal_port: local_port.get(),
                external_port: external_port.get(),
                nonce: None,
            },
            mapping_scope,
        )?;
        socket.connect((gateway, protocol::SERVER_PORT).into())?;

        let req = Request::Mapping {
            proto: protocol,
            local_port: local_port.into(),
            external_port: 0,
            lifetime_seconds: 0,
        };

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
            protocol: MappingProtocol::NatPmp,
            transport: transport(self.protocol),
            local: SocketAddrV4::new(self.local_ip, self.local_port.into()),
            external: SocketAddrV4::new(self.external_addr, self.external_port.into()),
            lease: Some(Duration::from_secs(self.lifetime_seconds.into())),
            gateway_binding: self.binding.clone(),
        }
    }
}

/// Probes the local gateway for NAT-PMP support.
pub async fn probe_available(
    local_ip: Ipv4Addr,
    gateway: Ipv4Addr,
    binding: Option<&GatewayBinding>,
    guard: Option<&crate::RequestGuard>,
) -> Result<(), Error> {
    match probe_available_fallible(local_ip, gateway, binding, guard).await {
        Ok(response) => {
            trace!("probe response: {response:?}");
            match response {
                Response::PublicAddress { .. } => Ok(()),
                _ => {
                    debug!("server returned an unexpected response type for probe");
                    Err(e!(Error::UnexpectedServerResponse))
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
) -> Result<Response, Error> {
    crate::check_request(binding, guard)?;
    binding::check(binding, local_ip, gateway)?;

    // create the socket and send the request
    let socket = binding::request_udp(
        binding,
        local_ip,
        guard.and_then(|g| g.io()).map(|f| f.as_ref()),
        igd_next::aio::controlled::Protocol::NatPmp,
        igd_next::aio::controlled::Purpose::Live,
    )?;
    socket.connect((gateway, protocol::SERVER_PORT).into())?;
    let req = Request::ExternalAddress;
    crate::check_request(binding, guard)?;
    socket.send(&req.encode()).await?;

    // wait for the response and decode it
    let mut buffer = vec![0; Response::MAX_SIZE];
    let read = tokio::time::timeout(RECV_TIMEOUT, socket.recv(&mut buffer))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "read timeout".to_string())
        })??;
    let response = Response::decode(&buffer[..read])?;

    Ok(response)
}
