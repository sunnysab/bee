use std::{
    net::{Ipv4Addr, SocketAddrV4},
    num::NonZeroU16,
    sync::Arc,
    time::Duration,
};

use igd_next::{
    AddAnyPortError, AddPortError, GetExternalIpError, GetGenericPortMappingEntryError,
    PortMappingEntry, PortMappingProtocol, RemovePortError, RequestError, SearchError,
    SearchOptions, aio as aigd,
};
use n0_error::{e, stack_error};
use rand::Rng;
use tracing::debug;

use super::Metrics;
use crate::{
    Protocol,
    binding::GatewayBinding,
    defaults::UPNP_SEARCH_TIMEOUT as SEARCH_TIMEOUT,
    mapping::{MappingInfo, MappingProtocol},
};

pub type Gateway = aigd::Gateway<aigd::tokio::Tokio>;

/// Seconds we ask the router to maintain the port mapping. Use 2 hours for now.
const PORT_MAPPING_LEASE_DURATION_SECONDS: u32 = 2 * 60 * 60;

/// A lease of zero seconds is what an IGD keeps until it is deleted: a permanent entry.
///
/// Nothing reclaims such an entry, so it is only ever asked for when the caller opted in or the
/// gateway already refused a bounded lease with `725 OnlyPermanentLeasesSupported`.
const PERMANENT_LEASE_DURATION_SECONDS: u32 = 0;

/// Tailscale uses the recommended port mapping lifetime for PMP, which is 2 hours. So we assume a
/// half lifetime of 1h. See <https://datatracker.ietf.org/doc/html/rfc6886#section-3.3>
const HALF_LIFETIME: Duration = Duration::from_secs(60 * 60);

/// Name with which unbound clients register the mapping in the router.
pub(crate) const PORT_MAPPING_DESCRIPTION: &str = "iroh-portmap";

/// Longest description a gateway is expected to accept.
const MAX_DESCRIPTION_LEN: usize = 64;

/// How many entries one ownership scan may read.
const OWNERSHIP_SCAN_ENTRIES: u32 = 128;

/// Deadline for one ownership scan.
///
/// The scan and the delete share the release budget, so the scan must not use all of it up.
const OWNERSHIP_SCAN_TIMEOUT: Duration = Duration::from_secs(1);

/// Fresh ownership tag for one bound client, used as the mapping description.
///
/// It is only used to recognise our own entries while enumerating the router's table, and is never
/// reported outside the mapping.
pub(crate) fn ownership_tag() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    let tag = format!("pm-{:032x}", u128::from_be_bytes(bytes));
    debug_assert!(tag.len() <= MAX_DESCRIPTION_LEN);
    tag
}

#[derive(derive_more::Debug, Clone)]
pub struct Mapping {
    /// Protocol for this mapping.
    protocol: PortMappingProtocol,
    /// The internet Gateway device (router) used to create this mapping.
    #[debug("{}", gateway)]
    gateway: Gateway,
    /// The external address obtained by this mapping.
    external_ip: Ipv4Addr,
    /// External port obtained by this mapping.
    external_port: NonZeroU16,
    /// Local address registered in the mapping.
    local_ip: Ipv4Addr,
    /// Local port registered in the mapping.
    local_port: NonZeroU16,
    /// Description this mapping is registered with, used to recognise our own entries.
    #[debug(skip)]
    description: String,
    /// The gateway granted a permanent entry, which no lease ever reclaims.
    permanent: bool,
}

#[allow(missing_docs)]
#[stack_error(derive, add_meta, std_sources, from_sources)]
#[non_exhaustive]
pub enum Error {
    #[error("Zero external port")]
    ZeroExternalPort {},
    #[error("igd device's external ip is ipv6")]
    NotIpv4 {},
    #[error("the reused gateway does not use the required binding")]
    BindingMismatch {},
    #[error("the port mapping entry belongs to another client")]
    NotOwned {},
    #[error("could not check who owns the port mapping entry")]
    OwnershipUnknown {},
    #[error("Remove Port")]
    RemovePort { source: RemovePortError },
    #[error("Search")]
    Search { source: SearchError },
    #[error("Get external IP")]
    GetExternalIp { source: GetExternalIpError },
    #[error("Add any port")]
    AddAnyPort { source: AddAnyPortError },
    #[error("IO")]
    Io { source: std::io::Error },
}

fn igd_protocol(protocol: Protocol) -> PortMappingProtocol {
    match protocol {
        Protocol::Udp => PortMappingProtocol::UDP,
        Protocol::Tcp => PortMappingProtocol::TCP,
    }
}

fn transport(protocol: PortMappingProtocol) -> Protocol {
    match protocol {
        PortMappingProtocol::UDP => Protocol::Udp,
        PortMappingProtocol::TCP => Protocol::Tcp,
    }
}

/// Who owns the entry registered for one external port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ownership {
    /// Internal address, port, protocol and description all match ours.
    Ours,
    /// The scan ended without an entry for this external port.
    ///
    /// The entry was not visible during the scan, which is no proof that the port is free.
    Free,
    /// The external port is registered to something that is not us.
    Foreign,
    /// The scan could not be completed, so ownership is unknown.
    Unknown,
}

impl Ownership {
    /// Fails for an entry a bound client must not act on.
    ///
    /// Only an entry that is ours, or one the scan could not see at all, may be used. Acting on an
    /// [`Ownership::Unknown`] entry could steal or duplicate a mapping of somebody else.
    pub(crate) fn allowed(self) -> Result<(), Error> {
        match self {
            Ownership::Ours | Ownership::Free => Ok(()),
            Ownership::Foreign => Err(e!(Error::NotOwned)),
            Ownership::Unknown => Err(e!(Error::OwnershipUnknown)),
        }
    }
}

/// The lease one UPnP request asks the gateway for.
///
/// A permanent entry (`NewLeaseDuration=0`) is never reclaimed by a lease, so it may outlive a
/// crashed process until it is deleted. Some gateways (RouterOS 7.24.4, for example) accept only a
/// permanent entry and answer a bounded one with `725 OnlyPermanentLeasesSupported`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lease {
    /// Ask for a bounded lease; a refusal is an error.
    Bounded,
    /// Ask for a bounded lease, and retry once with a permanent one when the gateway refuses it.
    BoundedThenPermanent,
    /// Ask for a permanent lease straight away, because this mapping is already permanent.
    Permanent,
}

/// Whether the gateway refuses a bounded lease with `725 OnlyPermanentLeasesSupported`.
fn refuses_bounded_port_lease(err: &AddPortError) -> bool {
    matches!(
        err,
        AddPortError::OnlyPermanentLeasesSupported
            | AddPortError::RequestError(RequestError::ErrorCode(725, _))
    )
}

/// Whether the gateway refuses a bounded lease with `725 OnlyPermanentLeasesSupported`.
///
/// `AddAnyPortMapping` answers reach this as a raw [`RequestError`], because the error code is only
/// translated on the `AddPortMapping` paths.
fn refuses_bounded_any_port_lease(err: &AddAnyPortError) -> bool {
    matches!(
        err,
        AddAnyPortError::OnlyPermanentLeasesSupported
            | AddAnyPortError::RequestError(RequestError::ErrorCode(725, _))
    )
}

impl Mapping {
    /// Creates a mapping, asking for the lease described by `lease`.
    ///
    /// A permanent fallback is retried exactly once and never in a loop.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn new(
        protocol: Protocol,
        local_addr: Ipv4Addr,
        port: NonZeroU16,
        gateway: Option<Gateway>,
        preferred_port: Option<NonZeroU16>,
        request: crate::RequestContext<'_>,
        description: &str,
        lease: Lease,
    ) -> Result<Self, Error> {
        let crate::RequestContext {
            binding: bound,
            guard,
        } = request;
        crate::check_request(bound, guard)?;
        // search for a gateway if there is not one already
        let gateway = match gateway {
            // a reused gateway must be bound the same way, or its requests leave the binding
            Some(known) if known.gateway_binding.as_ref() == bound => known,
            Some(_) => return Err(e!(Error::BindingMismatch)),
            None => search(bound, guard).await?,
        };
        let mut gateway = gateway;
        gateway.request_guard = guard.cloned();

        let std::net::IpAddr::V4(external_ip) = gateway.get_external_ip().await? else {
            return Err(e!(Error::NotIpv4));
        };

        let protocol = igd_protocol(protocol);
        let local = SocketAddrV4::new(local_addr, port.into());
        // a permanent mapping is already known, so no bounded attempt can succeed for it
        let bounded = match lease {
            Lease::Permanent => PERMANENT_LEASE_DURATION_SECONDS,
            Lease::Bounded | Lease::BoundedThenPermanent => PORT_MAPPING_LEASE_DURATION_SECONDS,
        };
        let may_fall_back = lease == Lease::BoundedThenPermanent;

        // A specific external port is only taken when we can see the entry is ours. Anything else
        // is left alone and a free port is requested instead.
        if let Some(external_port) = preferred_port
            && (bound.is_none()
                || ownership(
                    &gateway,
                    protocol,
                    external_port,
                    local_addr,
                    port,
                    description,
                )
                .await
                    == Ownership::Ours)
        {
            let mut seconds = bounded;
            let mut added = gateway
                .add_port(
                    protocol,
                    external_port.into(),
                    local.into(),
                    seconds,
                    description,
                )
                .await;
            if may_fall_back && added.as_ref().is_err_and(refuses_bounded_port_lease) {
                seconds = PERMANENT_LEASE_DURATION_SECONDS;
                added = gateway
                    .add_port(
                        protocol,
                        external_port.into(),
                        local.into(),
                        seconds,
                        description,
                    )
                    .await;
            }
            if added.is_ok() {
                return Ok(Mapping {
                    protocol,
                    gateway,
                    external_ip,
                    external_port,
                    local_ip: local_addr,
                    local_port: port,
                    description: description.to_string(),
                    permanent: seconds == PERMANENT_LEASE_DURATION_SECONDS,
                });
            }
        }

        let mut seconds = bounded;
        let external_port = match gateway
            .add_any_port(protocol, local.into(), seconds, description)
            .await
        {
            Ok(external_port) => external_port,
            Err(err) if may_fall_back && refuses_bounded_any_port_lease(&err) => {
                // one retry, never a loop
                seconds = PERMANENT_LEASE_DURATION_SECONDS;
                match gateway
                    .add_any_port(protocol, local.into(), seconds, description)
                    .await
                {
                    Ok(external_port) => external_port,
                    Err(retried) => {
                        // the refusal stays the cause the caller can act on
                        debug!("the permanent lease retry failed: {retried}");
                        return Err(e!(Error::AddAnyPort { source: err }));
                    }
                }
            }
            Err(err) => return Err(e!(Error::AddAnyPort { source: err })),
        };
        let external_port =
            NonZeroU16::try_from(external_port).map_err(|_| e!(Error::ZeroExternalPort))?;

        Ok(Mapping {
            protocol,
            gateway,
            external_ip,
            external_port,
            local_ip: local_addr,
            local_port: port,
            description: description.to_string(),
            permanent: seconds == PERMANENT_LEASE_DURATION_SECONDS,
        })
    }

    /// Renews the mapping before the lease runs out.
    ///
    /// The registration is repeated with the same description, so the entry stays recognisable as
    /// ours for the eventual release.
    pub(crate) async fn renew(
        &self,
        bound: Option<&GatewayBinding>,
        guard: Option<&crate::RequestGuard>,
    ) -> Result<Self, Error> {
        crate::check_request(bound, guard)?;
        let mut gateway = self.gateway.clone();
        gateway.request_guard = guard.cloned();
        if bound.is_some() {
            // a renewal keeps its external port: taking a new one would leave the old lease on the
            // gateway and silently change the external address
            ownership(
                &gateway,
                self.protocol,
                self.external_port,
                self.local_ip,
                self.local_port,
                &self.description,
            )
            .await
            .allowed()?;
        }
        // a permanent entry stays permanent: asking for a bounded lease again would only be
        // refused by the gateway that demanded the permanent one in the first place
        let lease = if self.permanent {
            Lease::Permanent
        } else {
            Lease::Bounded
        };
        Self::new(
            transport(self.protocol),
            self.local_ip,
            self.local_port,
            Some(gateway),
            Some(self.external_port),
            crate::RequestContext {
                binding: bound,
                guard,
            },
            &self.description,
            lease,
        )
        .await
    }

    pub fn half_lifetime(&self) -> Duration {
        HALF_LIFETIME
    }

    /// Releases the mapping.
    ///
    /// A bound client only removes an entry that still matches its own internal address, port,
    /// protocol and description. Anything else is left untouched.
    pub(crate) async fn release(self, bound: Option<&GatewayBinding>) -> Result<(), Error> {
        let Mapping {
            mut gateway,
            external_port,
            protocol,
            local_ip,
            local_port,
            description,
            ..
        } = self;

        // Only this owned, bounded release path may operate after revocation.
        gateway.request_guard = None;
        if bound.is_some() {
            let scan = ownership(
                &gateway,
                protocol,
                external_port,
                local_ip,
                local_port,
                &description,
            )
            .await;
            // never delete an entry that is not confirmed ours
            scan.allowed()?;
            if scan == Ownership::Free {
                debug!("port mapping entry is already gone");
                return Ok(());
            }
        }

        gateway.remove_port(protocol, external_port.into()).await?;
        Ok(())
    }

    /// What is known about this mapping.
    pub(crate) fn info(&self) -> MappingInfo {
        MappingInfo {
            protocol: MappingProtocol::Upnp,
            transport: transport(self.protocol),
            local: SocketAddrV4::new(self.local_ip, self.local_port.into()),
            external: SocketAddrV4::new(self.external_ip, self.external_port.into()),
            // the router never reports the lease it granted, so there is nothing to report; a
            // permanent entry is marked instead of inventing a duration for it
            lease: None,
            permanent: self.permanent,
            gateway_binding: self.gateway.gateway_binding.clone(),
        }
    }

    /// Returns the external gateway ip and port that can be used to contact this node.
    pub fn external(&self) -> (Ipv4Addr, NonZeroU16) {
        (self.external_ip, self.external_port)
    }
}

/// Searches for one UPnP gateway, pinned to the binding when there is one.
// SearchOptions is non-exhaustive, so a struct literal or an update of the default is impossible
#[allow(clippy::field_reassign_with_default)]
async fn search(
    bound: Option<&GatewayBinding>,
    guard: Option<&crate::RequestGuard>,
) -> Result<Gateway, Error> {
    crate::check_request(bound, guard)?;
    let mut options = SearchOptions::default();
    options.timeout = Some(SEARCH_TIMEOUT);
    options.gateway_binding = bound.cloned();
    options.request_guard = guard.cloned();

    // Wrap in manual timeout, because igd_next doesn't respect the set timeout
    let gateway = tokio::time::timeout(SEARCH_TIMEOUT, aigd::tokio::search_gateway(options))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "read timeout".to_string())
        })??;
    Ok(gateway)
}

/// Finds who owns the entry registered for `external_port`.
///
/// The scan is bounded by both the number of entries and a deadline.
async fn ownership(
    gateway: &Gateway,
    protocol: PortMappingProtocol,
    external_port: NonZeroU16,
    local_ip: Ipv4Addr,
    local_port: NonZeroU16,
    description: &str,
) -> Ownership {
    let scan = async {
        for index in 0..OWNERSHIP_SCAN_ENTRIES {
            match gateway.get_generic_port_mapping_entry(index).await {
                Ok(entry) => {
                    if entry.external_port != external_port.get() {
                        continue;
                    }
                    return if is_ours(&entry, protocol, local_ip, local_port, description) {
                        Ownership::Ours
                    } else {
                        Ownership::Foreign
                    };
                }
                Err(GetGenericPortMappingEntryError::SpecifiedArrayIndexInvalid) => {
                    return Ownership::Free;
                }
                Err(err) => {
                    debug!("could not read port mapping entry {index}: {err}");
                    return Ownership::Unknown;
                }
            }
        }
        // the table is longer than one bounded scan, so the rest of it is unchecked
        Ownership::Unknown
    };

    match tokio::time::timeout(OWNERSHIP_SCAN_TIMEOUT, scan).await {
        Ok(ownership) => ownership,
        Err(_) => Ownership::Unknown,
    }
}

fn is_ours(
    entry: &PortMappingEntry,
    protocol: PortMappingProtocol,
    local_ip: Ipv4Addr,
    local_port: NonZeroU16,
    description: &str,
) -> bool {
    entry.protocol == protocol
        && entry.internal_port == local_port.get()
        // a gateway may report a host name instead of the address, which we treat as foreign
        && entry.internal_client.parse::<Ipv4Addr>().is_ok_and(|ip| ip == local_ip)
        && entry.port_mapping_description == description
}

/// Searches for UPnP gateways.
pub async fn probe_available(
    metrics: &Arc<Metrics>,
    bound: Option<&GatewayBinding>,
    guard: Option<&crate::RequestGuard>,
) -> Option<Gateway> {
    metrics.upnp_probes.inc();

    match search(bound, guard).await {
        Ok(gateway) => Some(gateway),
        Err(err) => {
            metrics.upnp_probes_failed.inc();
            debug!("upnp probe failed: {err}");
            None
        }
    }
}
