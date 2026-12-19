//! Connects the host route guard policy to this node's live endpoints.
use crate::Node;
use bee_core::{Error, Result, routing::CidrPrefix};
use bee_platform::host::guard::Guard;
use std::{collections::BTreeSet, net::IpAddr};

impl Node {
    pub(crate) fn enable_host_guard(&mut self) {
        self.native_io.host_guard = Some(Guard::default());
    }

    pub(crate) fn set_host_endpoints(&mut self, endpoints: BTreeSet<IpAddr>) -> Result<()> {
        let guard = self
            .native_io
            .host_guard
            .as_mut()
            .ok_or(Error::Invalid("HOST_GUARD_REQUIRED"))?;
        guard.set_endpoints(endpoints)
    }

    pub(crate) fn check_host_endpoint(&mut self, address: IpAddr) -> Result<()> {
        if let Some(guard) = &mut self.native_io.host_guard {
            guard.check(address)?;
        }
        Ok(())
    }

    pub(crate) fn check_host_routes(&self) -> Result<()> {
        if self
            .native_io
            .host_guard
            .as_ref()
            .is_some_and(Guard::failed)
        {
            Err(Error::Host(bee_core::HostError::UnderlayRouteConflict))
        } else {
            Ok(())
        }
    }

    /// Includes configured and in-flight candidates, not only the last selected path.
    pub(crate) fn host_endpoints(&self) -> Result<BTreeSet<IpAddr>> {
        let mut endpoints = self
            .native_io
            .host_guard
            .as_ref()
            .map(|guard| guard.endpoints().clone())
            .unwrap_or_default();
        for socket in &self.transports.sockets {
            endpoints.insert(socket.local_addr()?.ip());
        }
        for neighbor in self.transports.neighbors.values() {
            endpoints.extend(neighbor.configured.iter().map(|address| address.ip()));
            endpoints.extend(neighbor.endpoints.iter().map(|address| address.ip()));
            endpoints.extend(neighbor.validated.keys().map(|(_, address)| address.ip()));
        }
        for ((_, address), edge) in &self.transports.tcp {
            let carrier = &edge.carrier;
            endpoints.insert(address.ip());
            endpoints.insert(carrier.local_addr()?.ip());
            endpoints.insert(carrier.peer_addr()?.ip());
        }
        endpoints.extend(self.peering.endpoint_ips());
        endpoints.extend(self.candidates.values().map(|(address, _)| address.ip()));
        endpoints.extend(
            self.transports
                .rebind_tuples
                .keys()
                .map(|(_, address)| address.ip()),
        );
        endpoints.extend(
            self.transports
                .rebind_selected
                .values()
                .map(|address| address.ip()),
        );
        if endpoints.len() > 512 {
            return Err(Error::Host(bee_core::HostError::EndpointsTooLarge));
        }
        Ok(endpoints)
    }

    /// While materialization is pending, both old and requested destinations remain protected.
    pub(crate) fn protect_host_routes(
        &mut self,
        routes: BTreeSet<CidrPrefix>,
        pending: bool,
    ) -> Result<()> {
        let endpoints = self.host_endpoints()?;
        let guard = self
            .native_io
            .host_guard
            .as_mut()
            .ok_or(Error::Invalid("HOST_GUARD_REQUIRED"))?;
        guard.protect(routes, &endpoints, pending)?;
        self.check_host_routes()
    }
}
