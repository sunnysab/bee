use std::{
    net::{Ipv4Addr, SocketAddrV4},
    num::NonZeroU16,
    sync::Arc,
    time::Duration,
};

use igd_next::{
    AddAnyPortError, AddPortError, GetExternalIpError, GetGenericPortMappingEntryError,
    PortMappingEntry, PortMappingProtocol, RemovePortError, SearchError, SearchOptions,
    aio as aigd,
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

/// Seconds we ask the router to maintain the port mapping.
///
/// The lease is bounded so a client that disappears stops owning the port; the gateway may still
/// ignore it, so this is a request and not a granted lifetime.
const PORT_MAPPING_LEASE_DURATION_SECONDS: u32 = 60;

/// The mapping is renewed after this much of its requested lease.
///
/// It bounds how long a failed renewal keeps claiming an entry the gateway may already have
/// dropped, and keeps the renewal period well inside the lease.
const HALF_LIFETIME: Duration = Duration::from_secs(10);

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
    gateway: Box<Gateway>,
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
    /// Host-minted scope of the attempt that created this mapping, [`None`] without a factory.
    http_scope: Option<u64>,
}

#[allow(missing_docs)]
#[stack_error(derive, add_meta, std_sources, from_sources)]
#[non_exhaustive]
pub enum Error {
    #[error("the mapping action schema is missing NewLeaseDuration")]
    MissingLeaseDuration {},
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
    #[error("a controlled mapping attempt has no host-minted scope")]
    MissingHttpScope {},
    #[error("a controlled mapping attempt has no confirmed anchor for its external port")]
    NoConfirmedAnchor {},
    #[error("Add port")]
    AddPort { source: AddPortError },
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

fn same_transport(
    gateway: &Gateway,
    binding: Option<&GatewayBinding>,
    guard: Option<&crate::RequestGuard>,
) -> bool {
    if gateway.gateway_binding.as_ref() != binding {
        return false;
    }
    let old = gateway
        .request_guard
        .as_ref()
        .and_then(crate::RequestGuard::io);
    let new = guard.and_then(crate::RequestGuard::io);
    match (old, new) {
        (None, None) => true,
        (Some(old), Some(new)) => Arc::ptr_eq(old, new),
        _ => false,
    }
}

fn require_lease_duration(gateway: &Gateway, action: &str) -> Result<(), Error> {
    if gateway
        .control_schema
        .get(action)
        .is_some_and(|schema| schema.iter().any(|argument| argument == "NewLeaseDuration"))
    {
        Ok(())
    } else {
        Err(e!(Error::MissingLeaseDuration))
    }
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

    /// Requires a confirmed match; a scan that saw nothing proves no ownership either.
    ///
    /// Used where a port must already be ours, not merely unused.
    fn confirmed(self) -> Result<(), Error> {
        match self {
            Ownership::Ours => Ok(()),
            Ownership::Free | Ownership::Foreign => Err(e!(Error::NotOwned)),
            Ownership::Unknown => Err(e!(Error::OwnershipUnknown)),
        }
    }
}

impl Mapping {
    /// Creates a mapping with a bounded lease.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn new(
        protocol: Protocol,
        local_addr: Ipv4Addr,
        port: NonZeroU16,
        gateway: Option<Gateway>,
        preferred_port: Option<NonZeroU16>,
        request: crate::RequestContext<'_>,
        description: &str,
    ) -> Result<Self, Error> {
        let crate::RequestContext {
            binding: bound,
            guard,
        } = request;
        crate::check_request(bound, guard)?;
        // search for a gateway if there is not one already
        let gateway = match gateway {
            // a reused gateway must be bound the same way, or its requests leave the binding
            Some(known) if same_transport(&known, bound, guard) => known,
            Some(_) => return Err(e!(Error::BindingMismatch)),
            None => search(bound, guard).await?,
        };
        let mut gateway = gateway;

        // The host mints one scope per attempt; a controlled attempt must carry it or fail here.
        let http_scope = match guard.and_then(crate::RequestGuard::io) {
            Some(factory) => {
                let Some(bound) = bound else {
                    return Err(e!(Error::MissingHttpScope));
                };
                let expected = preferred_port.map(NonZeroU16::get);
                match factory.http_mapping_scope(bound, expected) {
                    Ok(Some(scope)) => {
                        gateway.request_guard = guard
                            .cloned()
                            .map(|guard| guard.with_http_scope(Some(scope)));
                        Some(scope)
                    }
                    // A missing anchor ends this generation; it never becomes an unanchored try.
                    Ok(None) if expected.is_some() => return Err(e!(Error::NoConfirmedAnchor)),
                    Ok(None) => return Err(e!(Error::MissingHttpScope)),
                    Err(source) => return Err(e!(Error::Io { source })),
                }
            }
            None => {
                gateway.request_guard = guard.cloned();
                None
            }
        };
        let controlled = http_scope.is_some();

        let std::net::IpAddr::V4(external_ip) = gateway.get_external_ip().await? else {
            return Err(e!(Error::NotIpv4));
        };

        let protocol = igd_protocol(protocol);
        let local = SocketAddrV4::new(local_addr, port.into());
        // A specific external port is only taken when we can see the entry is ours. A controlled
        // attempt keeps that port or fails; an unbound one may still settle for a free port.
        if let Some(external_port) = preferred_port {
            let reusable = if controlled {
                ownership(
                    &gateway,
                    protocol,
                    external_port,
                    local_addr,
                    port,
                    description,
                )
                .await
                .confirmed()?;
                true
            } else {
                bound.is_none()
                    || ownership(
                        &gateway,
                        protocol,
                        external_port,
                        local_addr,
                        port,
                        description,
                    )
                    .await
                        == Ownership::Ours
            };
            if reusable {
                require_lease_duration(&gateway, "AddPortMapping")?;
                let added = gateway
                    .add_port(
                        protocol,
                        external_port.into(),
                        local.into(),
                        PORT_MAPPING_LEASE_DURATION_SECONDS,
                        description,
                    )
                    .await;
                if controlled {
                    // No migration: the prescan is not the grant, only a scan after the Add is.
                    added.map_err(|source| e!(Error::AddPort { source }))?;
                    ownership(
                        &gateway,
                        protocol,
                        external_port,
                        local_addr,
                        port,
                        description,
                    )
                    .await
                    .confirmed()?;
                    return Ok(Self::granted(
                        gateway,
                        protocol,
                        external_ip,
                        external_port,
                        local_addr,
                        port,
                        description,
                        http_scope,
                    ));
                }
                if added.is_ok() {
                    return Ok(Self::granted(
                        gateway,
                        protocol,
                        external_ip,
                        external_port,
                        local_addr,
                        port,
                        description,
                        http_scope,
                    ));
                }
            }
        }

        let action = if gateway.control_schema.contains_key("AddAnyPortMapping") {
            "AddAnyPortMapping"
        } else {
            "AddPortMapping"
        };
        require_lease_duration(&gateway, action)?;
        let external_port = gateway
            .add_any_port(
                protocol,
                local.into(),
                PORT_MAPPING_LEASE_DURATION_SECONDS,
                description,
            )
            .await?;
        let external_port =
            NonZeroU16::try_from(external_port).map_err(|_| e!(Error::ZeroExternalPort))?;
        // A successful Add is not ownership: a controlled gateway must also show our entry.
        if controlled {
            ownership(
                &gateway,
                protocol,
                external_port,
                local_addr,
                port,
                description,
            )
            .await
            .confirmed()?;
        }

        Ok(Self::granted(
            gateway,
            protocol,
            external_ip,
            external_port,
            local_addr,
            port,
            description,
            http_scope,
        ))
    }

    /// Builds the mapping of one confirmed attempt.
    #[allow(clippy::too_many_arguments)]
    fn granted(
        gateway: Gateway,
        protocol: PortMappingProtocol,
        external_ip: Ipv4Addr,
        external_port: NonZeroU16,
        local_ip: Ipv4Addr,
        local_port: NonZeroU16,
        description: &str,
        http_scope: Option<u64>,
    ) -> Self {
        Self {
            protocol,
            gateway: Box::new(gateway),
            external_ip,
            external_port,
            local_ip,
            local_port,
            description: description.to_string(),
            http_scope,
        }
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
        if !same_transport(&self.gateway, bound, guard) {
            return Err(e!(Error::BindingMismatch));
        }
        let mut gateway = self.gateway.clone();
        gateway.request_guard = guard.cloned();
        let Some(factory) = guard.and_then(crate::RequestGuard::io) else {
            // No factory: no scope, and the unbound path keeps its original rules.
            if bound.is_some() {
                // a renewal keeps its external port: taking a new one would leave the old lease on
                // the gateway and silently change the external address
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
            return Self::new(
                transport(self.protocol),
                self.local_ip,
                self.local_port,
                Some(*gateway),
                Some(self.external_port),
                crate::RequestContext {
                    binding: bound,
                    guard,
                },
                &self.description,
            )
            .await;
        };
        // A controlled renewal mints exactly one scope and never leaves this external port.
        let Some(bound) = bound else {
            return Err(e!(Error::MissingHttpScope));
        };
        let scope = match factory.http_mapping_scope(bound, Some(self.external_port.get())) {
            Ok(Some(scope)) => scope,
            Ok(None) => return Err(e!(Error::NoConfirmedAnchor)),
            Err(source) => return Err(e!(Error::Io { source })),
        };
        gateway.request_guard = guard
            .cloned()
            .map(|guard| guard.with_http_scope(Some(scope)));
        let std::net::IpAddr::V4(external_ip) = gateway.get_external_ip().await? else {
            return Err(e!(Error::NotIpv4));
        };
        let local = SocketAddrV4::new(self.local_ip, self.local_port.into());
        // Prescan this scope, add on the same port, then confirm; any other scan result fails.
        ownership(
            &gateway,
            self.protocol,
            self.external_port,
            self.local_ip,
            self.local_port,
            &self.description,
        )
        .await
        .confirmed()?;
        require_lease_duration(&gateway, "AddPortMapping")?;
        gateway
            .add_port(
                self.protocol,
                self.external_port.into(),
                local.into(),
                PORT_MAPPING_LEASE_DURATION_SECONDS,
                &self.description,
            )
            .await
            .map_err(|source| e!(Error::AddPort { source }))?;
        ownership(
            &gateway,
            self.protocol,
            self.external_port,
            self.local_ip,
            self.local_port,
            &self.description,
        )
        .await
        .confirmed()?;
        Ok(Self::granted(
            *gateway,
            self.protocol,
            external_ip,
            self.external_port,
            self.local_ip,
            self.local_port,
            &self.description,
            Some(scope),
        ))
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
            http_scope,
            ..
        } = self;

        let factory = gateway
            .request_guard
            .as_ref()
            .and_then(crate::RequestGuard::io)
            .cloned();
        let controlled = factory.is_some();
        if controlled && (bound.is_none() || gateway.gateway_binding.as_ref() != bound) {
            return Err(e!(Error::BindingMismatch));
        }
        if controlled && http_scope.is_none() {
            // A controlled cleanup must carry the scope of the attempt that registered the entry.
            return Err(e!(Error::MissingHttpScope));
        }
        let deadline = tokio::time::Instant::now() + crate::RELEASE_TIMEOUT;
        // Cleanup context is not authority; the host must check the actual operation and owner.
        gateway.request_guard = factory.map(|factory| {
            crate::RequestGuard::new(move || {
                if tokio::time::Instant::now() < deadline {
                    Ok(())
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "cleanup deadline expired",
                    ))
                }
            })
            .with_io(factory)
            .with_http_scope(http_scope)
            .with_purpose(aigd::controlled::Purpose::Cleanup {
                internal_port: local_port.get(),
                external_port: external_port.get(),
                nonce: None,
            })
        });
        let release = async {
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
                // The scan and delete are not atomic; only a confirmed match may be deleted.
                scan.allowed()?;
                if scan == Ownership::Free {
                    debug!("port mapping entry is already gone");
                    return Ok(());
                }
            }
            match gateway.remove_port(protocol, external_port.into()).await {
                // The scan already saw our entry; one that vanished since is what we wanted.
                Ok(()) | Err(RemovePortError::NoSuchPortMapping) => Ok(()),
                Err(source) => Err(e!(Error::RemovePort { source })),
            }
        };
        if controlled {
            tokio::time::timeout_at(deadline, release)
                .await
                .map_err(|_| {
                    e!(Error::Io {
                        source: std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "cleanup deadline expired"
                        )
                    })
                })?
        } else {
            release.await
        }
    }

    /// What is known about this mapping.
    pub(crate) fn info(&self) -> MappingInfo {
        MappingInfo {
            protocol: MappingProtocol::Upnp,
            transport: transport(self.protocol),
            local: SocketAddrV4::new(self.local_ip, self.local_port.into()),
            external: SocketAddrV4::new(self.external_ip, self.external_port.into()),
            // The router does not report the granted lease.
            lease: None,
            gateway_binding: self.gateway.gateway_binding.clone(),
        }
    }

    /// Returns the external gateway ip and port that can be used to contact this node.
    pub fn external(&self) -> (Ipv4Addr, NonZeroU16) {
        (self.external_ip, self.external_port)
    }

    /// The host-minted scope of the attempt that created this mapping, when it had one.
    ///
    /// This is a label, not an authorization capability.
    pub(crate) fn mapping_scope(&self) -> Option<u64> {
        self.http_scope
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
) -> Result<Gateway, Error> {
    metrics.upnp_probes.inc();

    match search(bound, guard).await {
        Ok(gateway) => Ok(gateway),
        Err(err) => {
            metrics.upnp_probes_failed.inc();
            debug!("upnp probe failed: {err}");
            Err(err)
        }
    }
}
