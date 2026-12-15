//! Prevents host routes from capturing this member's real transport endpoints.
use crate::Node;
use bee_core::{Error, Result, routing::CidrPrefix};
use std::{collections::BTreeSet, net::IpAddr};

#[derive(Default)]
pub(crate) struct Guard {
    routes: BTreeSet<CidrPrefix>,
    endpoints: BTreeSet<IpAddr>,
    failed: bool,
}

impl Guard {
    pub(crate) fn covers(&self, address: IpAddr) -> bool {
        self.routes.iter().any(|route| route.contains(address))
    }

    fn check(&mut self, address: IpAddr) -> Result<()> {
        if self.covers(address) {
            self.failed = true;
        }
        if self.failed {
            Err(Error::Invalid("HOST_UNDERLAY_ROUTE_CONFLICT"))
        } else {
            Ok(())
        }
    }
}

impl Node {
    pub(crate) fn enable_host_guard(&mut self) {
        self.native_io.host_guard = Some(Guard::default());
    }

    pub(crate) fn set_host_endpoints(&mut self, endpoints: BTreeSet<IpAddr>) -> Result<()> {
        if endpoints.len() > 512 {
            return Err(Error::Invalid("HOST_ENDPOINTS_TOO_LARGE"));
        }
        let guard = self
            .native_io
            .host_guard
            .as_mut()
            .ok_or(Error::Invalid("HOST_GUARD_REQUIRED"))?;
        for endpoint in &endpoints {
            guard.check(*endpoint)?;
        }
        guard.endpoints = endpoints;
        Ok(())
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
            .is_some_and(|guard| guard.failed)
        {
            Err(Error::Invalid("HOST_UNDERLAY_ROUTE_CONFLICT"))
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
            .map(|guard| guard.endpoints.clone())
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
            return Err(Error::Invalid("HOST_ENDPOINTS_TOO_LARGE"));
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
        if pending {
            guard.routes.extend(routes);
        } else {
            guard.routes = routes;
        }
        if guard.routes.len() > 2048 {
            guard.failed = true;
            return Err(Error::Invalid("HOST_ROUTES_TOO_LARGE"));
        }
        for endpoint in endpoints {
            guard.check(endpoint)?;
        }
        self.check_host_routes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_conflicts_are_sticky_and_unrelated_routes_are_allowed() {
        let mut guard = Guard::default();
        guard
            .routes
            .insert(CidrPrefix::new("10.42.0.0".parse().unwrap(), 24).unwrap());
        assert!(guard.check("127.0.0.1".parse().unwrap()).is_ok());
        assert!(guard.check("10.42.0.2".parse().unwrap()).is_err());
        guard.routes.clear();
        assert!(guard.check("127.0.0.1".parse().unwrap()).is_err());
    }

    #[test]
    fn endpoint_address_families_are_not_conflated() {
        let mut guard = Guard::default();
        guard
            .routes
            .insert(CidrPrefix::new("fd42::2".parse().unwrap(), 128).unwrap());
        assert!(guard.check("10.42.0.2".parse().unwrap()).is_ok());
        assert!(guard.check("fd42::2".parse().unwrap()).is_err());
    }
}
