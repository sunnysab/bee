//! Prevents host routes from capturing this member's real transport endpoints.
use crate::routes::VIEW_CAPACITY;
use bee_core::{Error, HostError, Result, routing::CidrPrefix};
use std::{collections::BTreeSet, net::IpAddr};

/// 保护索引按一份宿主视图的槽位预算限制唯一 IP，不占用待下发的路由槽位。
pub const MAX_ENDPOINTS: usize = VIEW_CAPACITY;

/// 规范 CIDR 从网络地址开始连续排列，只需检查不小于网络地址的首个端点。
pub fn contains_endpoint(prefix: CidrPrefix, endpoints: &BTreeSet<IpAddr>) -> bool {
    endpoints
        .range(prefix.addr()..)
        .next()
        .is_some_and(|ip| prefix.contains(*ip))
}

#[derive(Default)]
pub struct Guard {
    routes: BTreeSet<CidrPrefix>,
    endpoints: BTreeSet<IpAddr>,
    failed: bool,
}

impl Guard {
    pub fn endpoints(&self) -> &BTreeSet<IpAddr> {
        &self.endpoints
    }

    pub fn failed(&self) -> bool {
        self.failed
    }

    pub fn covers(&self, address: IpAddr) -> bool {
        self.routes.iter().any(|route| route.contains(address))
    }

    pub fn check(&mut self, address: IpAddr) -> Result<()> {
        if self.covers(address) {
            self.failed = true;
        }
        if self.failed {
            Err(Error::Host(HostError::UnderlayRouteConflict))
        } else {
            Ok(())
        }
    }

    pub fn set_endpoints(&mut self, endpoints: BTreeSet<IpAddr>) -> Result<()> {
        if endpoints.len() > MAX_ENDPOINTS {
            return Err(Error::Host(HostError::EndpointsTooLarge));
        }
        self.check_endpoints(&endpoints)?;
        self.endpoints = endpoints;
        Ok(())
    }

    /// While materialization is pending, both old and requested destinations remain protected.
    pub fn protect(&mut self, routes: BTreeSet<CidrPrefix>, endpoints: &BTreeSet<IpAddr>, pending: bool) -> Result<()> {
        if routes.len() > VIEW_CAPACITY {
            self.failed = true;
            return Err(Error::Host(HostError::RoutesTooLarge));
        }
        if endpoints.len() > MAX_ENDPOINTS {
            return Err(Error::Host(HostError::EndpointsTooLarge));
        }
        if pending {
            self.routes.extend(routes);
        } else {
            self.routes = routes;
        }
        if self.routes.len() > 2 * VIEW_CAPACITY {
            self.failed = true;
            return Err(Error::Host(HostError::RoutesTooLarge));
        }
        self.check_endpoints(endpoints)
    }

    fn check_endpoints(&mut self, endpoints: &BTreeSet<IpAddr>) -> Result<()> {
        if self.routes.iter().any(|route| contains_endpoint(*route, endpoints)) {
            self.failed = true;
        }
        if self.failed {
            Err(Error::Host(HostError::UnderlayRouteConflict))
        } else {
            Ok(())
        }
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
