//! A port mapping created with one of the supported protocols.

use std::{
    net::{Ipv4Addr, SocketAddrV4},
    num::NonZeroU16,
    time::Duration,
};

use n0_error::stack_error;

use super::{nat_pmp, pcp, upnp};
use crate::{Protocol, binding::GatewayBinding};

pub(super) trait PortMapped: std::fmt::Debug + Unpin {
    fn external(&self) -> (Ipv4Addr, NonZeroU16);
    /// Half the lifetime of a mapping. This is used to calculate when a mapping should be renewed.
    fn half_lifetime(&self) -> Duration;
}

/// Which protocol created a mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MappingProtocol {
    /// PCP.
    Pcp,
    /// NAT-PMP.
    NatPmp,
    /// UPnP.
    Upnp,
}

/// The mapping a client currently holds.
///
/// This only reports what the mapping protocol told us. It is not a check that the mapping works,
/// that the port is reachable from outside, or that the router still has the entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappingInfo {
    /// Protocol that created the mapping.
    pub protocol: MappingProtocol,
    /// Transport the mapping was requested for.
    pub transport: Protocol,
    /// Local address and port the router forwards to.
    pub local: SocketAddrV4,
    /// External address and port granted by the router.
    pub external: SocketAddrV4,
    /// Lease granted by the router, when it reports one.
    ///
    /// Always [`None`] for UPnP: the lease is requested but never confirmed. A permanent entry is
    /// reported here as [`None`] too, never as an invented duration.
    pub lease: Option<Duration>,
    /// The gateway keeps this entry until it is deleted, because no lease ever reclaims it.
    ///
    /// Only a UPnP mapping can be permanent, and only after an explicit opt-in or a gateway that
    /// refuses every bounded lease. Always `false` for PCP and NAT-PMP, which reject a zero
    /// lifetime.
    pub permanent: bool,
    /// Trusted egress of the client, [`None`] for the default route.
    pub gateway_binding: Option<GatewayBinding>,
}

/// A port mapping created with one of the supported protocols.
#[derive(derive_more::Debug, Clone)]
pub enum Mapping {
    /// A UPnP mapping.
    Upnp(upnp::Mapping),
    /// A PCP mapping.
    Pcp(pcp::Mapping),
    /// A NAT-PMP mapping.
    NatPmp(nat_pmp::Mapping),
}

/// Mapping error.
#[allow(missing_docs)]
#[stack_error(derive, add_meta, from_sources)]
#[non_exhaustive]
pub enum Error {
    #[error("PCP mapping failed")]
    Pcp { source: pcp::Error },
    #[error("NAT-PMP mapping failed")]
    NatPmp { source: nat_pmp::Error },
    #[error("UPnP mapping failed")]
    Upnp { source: upnp::Error },
    #[error("port mapping operation timed out")]
    Timeout {},
}

impl Mapping {
    /// Create a new PCP mapping.
    pub(crate) async fn new_pcp(
        protocol: Protocol,
        local_ip: Ipv4Addr,
        local_port: NonZeroU16,
        gateway: Ipv4Addr,
        external_addr: Option<(Ipv4Addr, NonZeroU16)>,
        bound: Option<&GatewayBinding>,
        guard: Option<&crate::RequestGuard>,
    ) -> Result<Self, Error> {
        pcp::Mapping::new(
            protocol,
            local_ip,
            local_port,
            gateway,
            external_addr,
            bound,
            guard,
        )
        .await
        .map(Self::Pcp)
        .map_err(Error::from)
    }

    /// Create a new NAT-PMP mapping.
    pub(crate) async fn new_nat_pmp(
        protocol: Protocol,
        local_ip: Ipv4Addr,
        local_port: NonZeroU16,
        gateway: Ipv4Addr,
        external_addr: Option<(Ipv4Addr, NonZeroU16)>,
        bound: Option<&GatewayBinding>,
        guard: Option<&crate::RequestGuard>,
    ) -> Result<Self, Error> {
        nat_pmp::Mapping::new(
            protocol,
            local_ip,
            local_port,
            gateway,
            external_addr.map(|(_addr, port)| port),
            bound,
            guard,
        )
        .await
        .map(Self::NatPmp)
        .map_err(Error::from)
    }

    /// Create a new UPnP mapping.
    ///
    /// `allow_permanent_lease` is the explicit opt-in for retrying a gateway's refusal of a
    /// bounded lease once with a permanent one.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn new_upnp(
        protocol: Protocol,
        local_ip: Ipv4Addr,
        local_port: NonZeroU16,
        gateway: Option<upnp::Gateway>,
        external_port: Option<NonZeroU16>,
        request: crate::RequestContext<'_>,
        description: &str,
        allow_permanent_lease: bool,
    ) -> Result<Self, Error> {
        let lease = if allow_permanent_lease {
            upnp::Lease::BoundedThenPermanent
        } else {
            upnp::Lease::Bounded
        };
        upnp::Mapping::new(
            protocol,
            local_ip,
            local_port,
            gateway,
            external_port,
            request,
            description,
            lease,
        )
        .await
        .map(Self::Upnp)
        .map_err(Error::from)
    }

    /// Renew the mapping before the server drops it.
    pub(crate) async fn renew(
        &self,
        bound: Option<&GatewayBinding>,
        guard: Option<&crate::RequestGuard>,
    ) -> Result<Self, Error> {
        match self {
            Mapping::Upnp(m) => m
                .renew(bound, guard)
                .await
                .map(Self::Upnp)
                .map_err(Error::from),
            Mapping::Pcp(m) => m
                .renew(bound, guard)
                .await
                .map(Self::Pcp)
                .map_err(Error::from),
            Mapping::NatPmp(m) => m
                .renew(bound, guard)
                .await
                .map(Self::NatPmp)
                .map_err(Error::from),
        }
    }

    /// Release the mapping.
    pub(crate) async fn release(self, bound: Option<&GatewayBinding>) -> Result<(), Error> {
        match self {
            Mapping::Upnp(m) => m.release(bound).await?,
            Mapping::Pcp(m) => m.release(bound).await?,
            Mapping::NatPmp(m) => m.release(bound).await?,
        }
        Ok(())
    }

    /// What is known about this mapping.
    pub(crate) fn info(&self) -> MappingInfo {
        match self {
            Mapping::Upnp(m) => m.info(),
            Mapping::Pcp(m) => m.info(),
            Mapping::NatPmp(m) => m.info(),
        }
    }
}

impl PortMapped for Mapping {
    fn external(&self) -> (Ipv4Addr, NonZeroU16) {
        match self {
            Mapping::Upnp(m) => m.external(),
            Mapping::Pcp(m) => m.external(),
            Mapping::NatPmp(m) => m.external(),
        }
    }

    fn half_lifetime(&self) -> Duration {
        match self {
            Mapping::Upnp(m) => m.half_lifetime(),
            Mapping::Pcp(m) => m.half_lifetime(),
            Mapping::NatPmp(m) => m.half_lifetime(),
        }
    }
}
