//! Linux 宿主 TUN、路由、NAT 和后台核对。
use crate::Node;
use bee_core::{Error, HostError, NodeId, Result};
use bee_platform::{
    host::{
        TIMEOUT,
        check::{HostCheck, HostCheckEvent},
    },
    routes::{Desired, Routes},
    tun::Tun,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::IpAddr,
    task::{Context, Poll},
    time::Instant,
};

pub(super) struct HostIo {
    routes: Routes,
    pub(super) tun: Tun,
    pub(super) send_cpu: crate::native::SendCpu,
    endpoints: BTreeSet<IpAddr>,
    next_check: u64,
    check: Option<HostCheck>,
    check_generation: u64,
    check_pending: bool,
    check_deadline: Option<Instant>,
    pub(super) verified: bool,
    pub(super) write_blocked: bool,
}

/// The one-host prefix an IPAM member address is installed as. A member address is never a
/// subnet, so this can never widen into one.
fn host_prefix(address: IpAddr) -> bee_core::routing::CidrPrefix {
    let len = if address.is_ipv4() { 32 } else { 128 };
    bee_core::routing::CidrPrefix::new(address, len).expect("host length fits the family")
}

fn route_conflicts(prefix: bee_core::routing::CidrPrefix, local: &[IpAddr], endpoints: &BTreeSet<IpAddr>) -> bool {
    local.iter().chain(endpoints).any(|address| prefix.contains(*address))
}

#[allow(clippy::too_many_arguments)]
fn import_relation_routes(
    routes: &mut BTreeSet<bee_core::routing::CidrPrefix>,
    peering_routes: &mut BTreeSet<bee_core::routing::CidrPrefix>,
    relation_routes: impl IntoIterator<Item = bee_core::routing::CidrPrefix>,
    local: &[IpAddr],
    addresses: &BTreeMap<IpAddr, NodeId>,
    endpoints: &BTreeSet<IpAddr>,
    private_table: bool,
) -> u64 {
    let mut conflicts = 0u64;
    for prefix in relation_routes {
        if route_conflicts(prefix, local, endpoints)
            || addresses.keys().any(|address| prefix.contains(*address))
            || (!private_table && routes.iter().any(|other| other.overlaps(&prefix)))
        {
            conflicts = conflicts.saturating_add(1);
            continue;
        }
        if private_table {
            peering_routes.insert(prefix);
        } else {
            routes.insert(prefix);
        }
    }
    conflicts
}

fn confirm_host_routes(node: &mut Node, verified: bool, address: u64, kernel: u64) -> Result<bool> {
    if verified {
        node.confirm_address_routes(address, kernel)?;
    } else {
        node.withdraw_address_forwarding();
    }
    Ok(verified)
}

impl HostIo {
    pub(super) fn new(routes: Routes, tun: Tun) -> Self {
        Self {
            routes,
            tun,
            send_cpu: Default::default(),
            endpoints: BTreeSet::new(),
            next_check: 0,
            check: None,
            check_generation: 0,
            check_pending: false,
            check_deadline: None,
            verified: false,
            write_blocked: false,
        }
    }

    pub(super) fn tun_name(&self) -> &str {
        self.tun.name()
    }

    pub(super) fn refresh_owned_mtu(&mut self, requested: usize) -> Result<usize> {
        self.routes.check_host_device()?;
        let actual = self.tun.set_owned_mtu(requested)?;
        self.routes.check_host_device()?;
        Ok(actual)
    }

    pub(super) fn close(mut self) -> Result<()> {
        let result = self.routes.close_host();
        self.tun.close();
        result
    }

    pub(super) fn poll_check_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.check_pending {
            return Poll::Pending;
        }
        self.check.as_mut().map_or(Poll::Pending, |check| check.poll_ready(cx))
    }

    /// The address view disappeared: stop accepting new business traffic, fence installed routes,
    /// and withdraw the confirmed forwarding state.
    pub(super) fn withdraw_view(&mut self, node: &mut Node) -> Result<()> {
        node.withdraw_address_forwarding();
        self.write_blocked = false;
        self.verified = false;
        self.check_generation = self.check_generation.wrapping_add(1);
        self.next_check = 0;
        self.routes.check_host_device().inspect_err(|_| {
            self.verified = false;
            node.withdraw_address_forwarding();
        })?;
        self.poll_host_check(node)?;
        if self.routes.version().is_some() {
            let result = self.routes.fence_host(Instant::now() + TIMEOUT);
            if result.is_ok() {
                node.protect_host_routes(BTreeSet::new(), false)?;
            }
            return result;
        }
        Ok(())
    }

    pub(super) fn materialize(
        &mut self,
        node: &mut Node,
        address_version: u64,
        local: &[IpAddr],
        addresses: &BTreeMap<IpAddr, NodeId>,
        now: u64,
    ) -> Result<bool> {
        let endpoints = node.host_endpoints()?;
        let mut routes: BTreeSet<bee_core::routing::CidrPrefix> = addresses
            .iter()
            .filter(|(_, owner)| **owner != node.id())
            .map(|(ip, _)| host_prefix(*ip))
            .collect();
        // 有路由模块的节点都要把「判定有效的转接前缀」装进下发链路：客户端借别人的子网要装，
        // 网关转发自己发布的前缀也要装远端前缀。只有发布前缀的节点才会转发并对自己的前缀做
        // NAT，所以客户端那次 install 不带 masquerade/forward。
        let mut masquerade = BTreeSet::new();
        let mut forward = false;
        // The plan is exactly what `syscall`s once per materialization; extending `routes` with the
        // steered prefixes clones only those, never the masquerade set the plan also hands over.
        // A remote advertiser can claim a prefix that covers this node's own address or a real
        // endpoint. Validating that as a desired state fails the whole pump, which would let one
        // authorized advertiser take a receiver down merely by publishing. Such entries are
        // dropped and counted here, and the rest of the view still materializes.
        let mut conflicting = 0u64;
        if let Some(plan) = node.routing_plan() {
            for prefix in &plan.routes {
                if route_conflicts(*prefix, local, &endpoints) {
                    conflicting = conflicting.saturating_add(1);
                    continue;
                }
                routes.insert(*prefix);
            }
            // A masqueraded prefix must not be the overlay's own member space: `172.29.0.0/16`
            // is in `allowed_prefixes` (the helper may own addresses there), so publishing it
            // with NAT would put this node's TUN address inside its own NAT prefix and blur
            // "member address" against "LAN host" for both gateway predicates.
            //
            // Checked here because this is the only layer holding both sets: `local` is exactly
            // this node's overlay addresses from the address view, while the helper's policy only
            // knows the grant. A gateway is legitimately addressed *inside* the LAN it NATs, so
            // containing another interface's address must stay allowed; containing a TUN address
            // must not.
            //
            // Assigned first: `masquerade` starts as the empty set that a non-gateway returns, so
            // filtering it before this line silently dropped every masqueraded prefix and the
            // helper was asked to NAT nothing.
            masquerade = plan.masquerade.clone();
            masquerade.retain(|prefix: &bee_core::routing::CidrPrefix| {
                if prefix.is_default() || !local.iter().any(|address| prefix.contains(*address)) {
                    return true;
                }
                conflicting = conflicting.saturating_add(1);
                false
            });
            forward = plan.forward && !masquerade.is_empty() && !local.is_empty();
            if !forward {
                masquerade.clear();
            }
        }
        // 跨网路由只为本机 TUN 引流，不打开内核转发或 NAT。配置了私有策略表时，
        // 导入前缀进入该表并由策略规则选择；否则保持旧行为写入主表。
        let policy_table = self.routes.peering_table();
        let mut peering_routes = BTreeSet::new();
        let mut peering_sources = BTreeSet::new();
        let mut applied_peering_routes = false;
        for route in node.peering_routes() {
            if policy_table.is_some() {
                peering_sources.extend(route.export_prefixes.iter().copied());
            }
            for prefix in &route.import_prefixes {
                if route_conflicts(*prefix, local, &endpoints)
                    || addresses.keys().any(|address| prefix.contains(*address))
                {
                    conflicting = conflicting.saturating_add(1);
                } else if policy_table.is_some() {
                    peering_routes.insert(*prefix);
                    applied_peering_routes = true;
                } else {
                    routes.insert(*prefix);
                    applied_peering_routes = true;
                }
            }
        }
        let (relation_routes, relation_rejected) = node.peering_relation_host_routes(node.clock_wall);
        conflicting = conflicting.saturating_add(relation_rejected as u64);
        conflicting = conflicting.saturating_add(import_relation_routes(
            &mut routes,
            &mut peering_routes,
            relation_routes,
            local,
            addresses,
            &endpoints,
            policy_table.is_some(),
        ));
        if conflicting > 0 {
            node.record_drop_count(Error::Invalid("ROUTE_LOCAL_CONFLICT"), conflicting);
        }
        let mut desired = Desired {
            version: 0,
            addresses: local.iter().copied().collect(),
            routes,
            peering_routes,
            peering_sources,
            masquerade,
            forward,
        };
        self.routes.assign_host_version(&mut desired)?;
        self.routes.check_host_device().inspect_err(|_| {
            self.verified = false;
            node.withdraw_address_forwarding();
        })?;
        let deadline = Instant::now() + TIMEOUT;
        let changed = self.routes.version() != Some(desired.version);
        // 新端点先做内存冲突检查；变更路由时 apply_host 会同步校验并安装新内容。
        // 已确认的视图在后台复查期间保持可用，首次确认或检查失败仍会拒绝转发。
        if !changed && self.endpoints != endpoints {
            bee_platform::host::resource::check_endpoints(
                &desired.addresses,
                &desired.routes,
                &desired.masquerade,
                &endpoints,
            )
            .inspect_err(|_| {
                self.verified = false;
                node.withdraw_address_forwarding();
            })?;
        }
        if changed || self.endpoints != endpoints {
            self.check_generation = self.check_generation.wrapping_add(1);
            self.endpoints = endpoints.clone();
            self.next_check = 0;
        }
        if changed {
            node.withdraw_address_forwarding();
            let protected: BTreeSet<_> = desired
                .addresses
                .iter()
                .copied()
                .map(host_prefix)
                .chain(desired.routes.iter().copied())
                .chain(desired.peering_routes.iter().copied())
                .chain(desired.masquerade.iter().copied().filter(|prefix| !prefix.is_default()))
                .collect();
            node.protect_host_routes(protected.clone(), true)?;
            self.routes
                .apply_host(&desired, &endpoints, deadline)
                .inspect_err(|_| {
                    self.verified = false;
                    node.withdraw_address_forwarding();
                })?;
            if applied_peering_routes {
                super::super::runtime::startup_stage("peering_routes_applied");
            }
            node.protect_host_routes(protected, false)?;
        }
        if self.check.is_none() {
            self.check = Some(HostCheck::new()?);
        }
        self.poll_host_check(node)?;
        let check = self.check.as_ref().expect("检查线程已创建");
        if !self.check_pending && now >= self.next_check {
            let request = self.routes.host_check(&endpoints).inspect_err(|_| {
                self.verified = false;
                node.withdraw_address_forwarding();
            })?;
            check
                .submit(self.check_generation, request, deadline)
                .inspect_err(|_| node.withdraw_address_forwarding())?;
            self.check_pending = true;
            self.check_deadline = Some(deadline);
            self.next_check = now.saturating_add(1_000);
        }
        confirm_host_routes(node, self.verified, address_version, desired.version)
    }

    fn poll_host_check(&mut self, node: &mut Node) -> Result<()> {
        let Some(check) = &mut self.check else {
            return Ok(());
        };
        if self.check_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            self.verified = false;
            node.withdraw_address_forwarding();
            return Err(Error::Host(HostError::CheckDeadline));
        }
        match check.try_recv() {
            HostCheckEvent::Ready { generation, verified } => {
                self.check_pending = false;
                self.check_deadline = None;
                if generation == self.check_generation {
                    self.verified = verified.inspect_err(|_| {
                        self.verified = false;
                        node.withdraw_address_forwarding();
                    })?;
                }
            }
            HostCheckEvent::Pending => {}
            HostCheckEvent::Stopped => {
                self.verified = false;
                node.withdraw_address_forwarding();
                return Err(Error::Host(HostError::CheckStopped));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relation_host_routes_respect_local_protection_and_policy_table() {
        let prefix = bee_core::routing::CidrPrefix::new("10.9.0.3".parse().unwrap(), 32).unwrap();
        let endpoint: IpAddr = "10.9.0.1".parse().unwrap();
        let local = vec!["10.1.0.1".parse().unwrap()];
        let addresses = BTreeMap::from([("10.1.0.2".parse().unwrap(), [1; 32])]);
        let mut routes = BTreeSet::new();
        let mut peering = BTreeSet::new();
        assert_eq!(
            import_relation_routes(
                &mut routes,
                &mut peering,
                [prefix],
                &local,
                &addresses,
                &BTreeSet::from([endpoint]),
                false,
            ),
            0
        );
        assert!(routes.contains(&prefix) && peering.is_empty());

        let mut routes = BTreeSet::new();
        let mut peering = BTreeSet::new();
        assert_eq!(
            import_relation_routes(
                &mut routes,
                &mut peering,
                [prefix],
                &["10.9.0.3".parse().unwrap()],
                &addresses,
                &BTreeSet::from([endpoint]),
                false,
            ),
            1
        );
        assert!(routes.is_empty() && peering.is_empty());
        assert_eq!(
            import_relation_routes(
                &mut routes,
                &mut peering,
                [prefix],
                &local,
                &BTreeMap::from([("10.9.0.3".parse().unwrap(), [1; 32])]),
                &BTreeSet::from([endpoint]),
                false,
            ),
            1
        );
        assert_eq!(
            import_relation_routes(
                &mut routes,
                &mut peering,
                [prefix],
                &local,
                &addresses,
                &BTreeSet::from(["10.9.0.3".parse().unwrap()]),
                false,
            ),
            1
        );

        let parent = bee_core::routing::CidrPrefix::new("10.9.0.0".parse().unwrap(), 24).unwrap();
        routes.insert(parent);
        let mut peering = BTreeSet::new();
        assert_eq!(
            import_relation_routes(
                &mut routes,
                &mut peering,
                [prefix],
                &local,
                &addresses,
                &BTreeSet::new(),
                false,
            ),
            1
        );
        let mut routes = BTreeSet::from([parent]);
        assert_eq!(
            import_relation_routes(
                &mut routes,
                &mut peering,
                [prefix],
                &local,
                &addresses,
                &BTreeSet::new(),
                true,
            ),
            0
        );
        assert_eq!(routes.len(), 1);
        assert!(peering.contains(&prefix));
    }

    #[test]
    fn a_disappearing_underlay_endpoint_allows_its_prefix_again() {
        let prefix = bee_core::routing::CidrPrefix::new("10.42.0.0".parse().unwrap(), 24).unwrap();
        let endpoint = "10.42.0.2".parse().unwrap();
        let local = ["172.29.0.1".parse().unwrap()];
        assert!(route_conflicts(prefix, &local, &BTreeSet::from([endpoint])));
        assert!(!route_conflicts(prefix, &local, &BTreeSet::new()));
    }

    #[test]
    fn losing_verified_host_routes_withdraws_business_materialization() {
        let mut lab = super::super::super::tests::enabled();
        let node = &mut lab.nodes[0];
        node.require_address_forwarding().unwrap();
        let version = node.address_view().unwrap().version;
        assert!(confirm_host_routes(node, true, version, 1).unwrap());
        node.confirm_address_forwarding(version).unwrap();
        assert_eq!(node.kernel_route_version(), Some(1));
        assert!(!confirm_host_routes(node, false, version, 1).unwrap());
        assert!(node.kernel_route_version().is_none());
        assert!(!node.managed_business_ready());
    }

    #[test]
    fn background_host_checks_apply_only_current_results_and_withdraw_on_error() {
        let mut lab = super::super::super::tests::enabled();
        let node = &mut lab.nodes[0];
        node.require_address_forwarding().unwrap();
        let version = node.address_view().unwrap().version;
        let (tun, _peer) = Tun::test_pair().unwrap();
        let routes = Routes::new(std::process::id(), 1, "test").unwrap();
        let mut host = HostIo::new(routes, tun);
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        host.check = Some(HostCheck::new().unwrap());
        host.check_generation = 1;
        host.check_pending = true;
        host.check_deadline = Some(deadline);
        host.check
            .as_ref()
            .unwrap()
            .submit(
                1,
                bee_platform::host::resource::MaterializedCheck::test_empty(),
                deadline,
            )
            .unwrap();
        crate::runtime::handle().block_on(async {
            tokio::time::timeout_at(deadline.into(), std::future::poll_fn(|cx| host.poll_check_ready(cx)))
                .await
                .expect("路由检查未唤醒主循环")
                .unwrap();
        });
        assert!(host.check_pending);
        host.poll_host_check(node).unwrap();
        assert!(!host.check_pending);
        assert!(host.verified);
        assert!(confirm_host_routes(node, host.verified, version, 1).unwrap());
        node.confirm_address_forwarding(version).unwrap();
        assert!(node.managed_business_ready());

        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        host.check_pending = true;
        host.check_deadline = Some(deadline);
        host.check
            .as_ref()
            .unwrap()
            .submit(
                1,
                bee_platform::host::resource::MaterializedCheck::test_empty(),
                deadline,
            )
            .unwrap();
        host.endpoints.insert("192.0.2.1".parse().unwrap());
        host.check_generation = 2;
        while host.check_pending {
            host.poll_host_check(node).unwrap();
            std::thread::yield_now();
        }
        assert!(host.verified);
        assert!(node.managed_business_ready());

        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        host.check_pending = true;
        host.check_deadline = Some(deadline);
        host.check
            .as_ref()
            .unwrap()
            .submit(
                1,
                bee_platform::host::resource::MaterializedCheck::test_conflict(),
                deadline,
            )
            .unwrap();
        while host.check_pending {
            host.poll_host_check(node).unwrap();
            std::thread::yield_now();
        }
        assert!(host.verified);
        assert!(node.managed_business_ready());

        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        host.check_pending = true;
        host.check_deadline = Some(deadline);
        host.check
            .as_ref()
            .unwrap()
            .submit(
                2,
                bee_platform::host::resource::MaterializedCheck::test_conflict(),
                deadline,
            )
            .unwrap();
        let error = loop {
            match host.poll_host_check(node) {
                Ok(()) => std::thread::yield_now(),
                Err(error) => break error,
            }
        };
        assert!(matches!(error, Error::Host(bee_core::HostError::EndpointConflict)));
        assert!(!host.verified);
        assert!(!node.managed_business_ready());
        assert!(node.kernel_route_version().is_none());
    }
}
