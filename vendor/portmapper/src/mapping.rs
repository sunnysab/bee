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
    /// Always [`None`] for UPnP: the lease is requested but never confirmed.
    pub lease: Option<Duration>,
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

impl Error {
    /// A confirmed NAT-PMP renewal may have changed or deleted the current lease.
    pub(crate) fn lease_uncertain(&self) -> bool {
        matches!(
            self,
            Self::NatPmp {
                source: nat_pmp::Error::LeaseUncertain { .. },
                ..
            }
        )
    }

    /// A controlled UPnP attempt found no confirmed anchor for the external port it must keep.
    ///
    /// This is the only error that ends a UPnP generation; refusals, timeouts and unowned entries
    /// must not be read as one.
    pub(crate) fn anchor_lost(&self) -> bool {
        matches!(
            self,
            Self::Upnp {
                source: upnp::Error::NoConfirmedAnchor { .. },
                ..
            }
        )
    }

    /// Classifies only facts supplied by the structured error chain.
    pub(crate) fn failure_kind(&self) -> crate::MappingFailureKind {
        match self {
            Self::Pcp { source, .. } => pcp_failure_kind(source),
            Self::NatPmp { source, .. } => nat_pmp_failure_kind(source),
            Self::Upnp { source, .. } => upnp_failure_kind(source),
            Self::Timeout { .. } => crate::MappingFailureKind::Timeout,
        }
    }
}

fn io_failure_kind(error: &std::io::Error) -> crate::MappingFailureKind {
    if error.kind() == std::io::ErrorKind::TimedOut {
        crate::MappingFailureKind::Timeout
    } else {
        crate::MappingFailureKind::Other
    }
}

pub(crate) fn pcp_failure_kind(error: &pcp::Error) -> crate::MappingFailureKind {
    use crate::MappingFailureKind::{Other, Refused, Unsupported};
    match error {
        pcp::Error::Io { source, .. } => io_failure_kind(source),
        pcp::Error::Protocol {
            source: pcp::protocol::Error::ErrorCode { source, .. },
            ..
        } => match u8::from(*source) {
            2 => Refused,                 // NOT_AUTHORIZED
            1 | 4 | 5 | 9 => Unsupported, // UNSUPP_VERSION/OPCODE/OPTION/PROTOCOL
            _ => Other,
        },
        _ => Other,
    }
}

pub(crate) fn nat_pmp_failure_kind(error: &nat_pmp::Error) -> crate::MappingFailureKind {
    use crate::MappingFailureKind::{Other, Refused, Unsupported};
    match error {
        nat_pmp::Error::LeaseUncertain { source, .. } => nat_pmp_failure_kind(source),
        nat_pmp::Error::Io { source, .. } => io_failure_kind(source),
        nat_pmp::Error::Protocol { source, .. } => match source {
            nat_pmp::protocol::Error::NotAuthorizedOrRefused { .. } => Refused,
            nat_pmp::protocol::Error::UnsupportedVersion { .. }
            | nat_pmp::protocol::Error::UnsupportedOpcode { .. } => Unsupported,
            _ => Other,
        },
        _ => Other,
    }
}

fn upnp_request_failure_kind(error: &igd_next::RequestError) -> crate::MappingFailureKind {
    use crate::MappingFailureKind::{Other, Unsupported};
    match error {
        igd_next::RequestError::IoError(source) => io_failure_kind(source),
        igd_next::RequestError::UnsupportedAction(_) => Unsupported,
        _ => Other,
    }
}

pub(crate) fn upnp_failure_kind(error: &upnp::Error) -> crate::MappingFailureKind {
    use crate::MappingFailureKind::{Other, Refused, Timeout, Unsupported};
    match error {
        upnp::Error::Io { source, .. } => io_failure_kind(source),
        upnp::Error::MissingLeaseDuration { .. } => Unsupported,
        // A controlled renewal keeps its port, so an AddPort refusal must keep its own reason.
        upnp::Error::AddPort { source, .. } => match source {
            igd_next::AddPortError::ActionNotAuthorized => Refused,
            igd_next::AddPortError::OnlyPermanentLeasesSupported => Unsupported,
            igd_next::AddPortError::RequestError(source) => upnp_request_failure_kind(source),
            _ => Other,
        },
        upnp::Error::Search { source, .. } => match source {
            igd_next::SearchError::NoResponseWithinTimeout => Timeout,
            igd_next::SearchError::IoError(source) => io_failure_kind(source),
            _ => Other,
        },
        upnp::Error::GetExternalIp { source, .. } => match source {
            igd_next::GetExternalIpError::ActionNotAuthorized => Refused,
            igd_next::GetExternalIpError::RequestError(source) => upnp_request_failure_kind(source),
        },
        upnp::Error::AddAnyPort { source, .. } => match source {
            igd_next::AddAnyPortError::ActionNotAuthorized => Refused,
            igd_next::AddAnyPortError::OnlyPermanentLeasesSupported => Unsupported,
            igd_next::AddAnyPortError::RequestError(source) => upnp_request_failure_kind(source),
            _ => Other,
        },
        upnp::Error::RemovePort { source, .. } => match source {
            igd_next::RemovePortError::ActionNotAuthorized => Refused,
            igd_next::RemovePortError::RequestError(source) => upnp_request_failure_kind(source),
            _ => Other,
        },
        _ => Other,
    }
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
        request: crate::RequestContext<'_>,
        pending: &nat_pmp::Pending,
    ) -> Result<Self, Error> {
        nat_pmp::Mapping::new_with_pending(
            protocol,
            local_ip,
            local_port,
            gateway,
            external_addr.map(|(_addr, port)| port),
            request,
            Some(pending),
        )
        .await
        .map(Self::NatPmp)
        .map_err(Error::from)
    }

    /// Create a new UPnP mapping.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn new_upnp(
        protocol: Protocol,
        local_ip: Ipv4Addr,
        local_port: NonZeroU16,
        gateway: Option<upnp::Gateway>,
        external_port: Option<NonZeroU16>,
        request: crate::RequestContext<'_>,
        description: &str,
    ) -> Result<Self, Error> {
        upnp::Mapping::new(
            protocol,
            local_ip,
            local_port,
            gateway,
            external_port,
            request,
            description,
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
        pending: &nat_pmp::Pending,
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
                .renew_with_pending(
                    crate::RequestContext {
                        binding: bound,
                        guard,
                    },
                    Some(pending),
                )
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

    /// The MAP socket label retained by this mapping, when available.
    /// The mapping scope is available for every protocol, [`None`] only without a factory.
    pub(crate) fn mapping_scope(&self) -> Option<u64> {
        match self {
            Mapping::Upnp(m) => m.mapping_scope(),
            Mapping::Pcp(m) => m.mapping_scope(),
            Mapping::NatPmp(m) => m.mapping_scope(),
        }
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
