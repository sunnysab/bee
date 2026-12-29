//! Linux 宿主 TUN、路由、NAT 和后台核对。
use crate::Node;
use bee_core::{Error, HostError, NodeId, Result, peering::authorization::PeeringRelationId};
use bee_platform::{
    host::{
        TIMEOUT,
        check::{HostCheck, HostCheckEvent},
    },
    routes::{Desired, Routes, VIEW_CAPACITY},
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
    pool_routes: BTreeSet<bee_core::routing::CidrPrefix>,
    locals: BTreeSet<IpAddr>,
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
    local.iter().any(|address| prefix.contains(*address))
        || bee_platform::host::guard::contains_endpoint(prefix, endpoints)
}

/// 仅安装关系的精确目标主机路由。同一关系经治理规则明确授权的父前缀可以覆盖该关系的
/// 目标主机路由；与 LAN、路由计划、无关关系或其他关系前缀的重叠仍按冲突拒绝。
#[allow(clippy::too_many_arguments)]
fn import_relation_routes_scoped(
    routes: &mut BTreeSet<bee_core::routing::CidrPrefix>,
    peering_routes: &mut BTreeSet<bee_core::routing::CidrPrefix>,
    relation_routes: impl IntoIterator<Item = (PeeringRelationId, bee_core::routing::CidrPrefix)>,
    local: &[IpAddr],
    addresses: &BTreeMap<IpAddr, NodeId>,
    endpoints: &BTreeSet<IpAddr>,
    private_table: bool,
    governance_parents: &BTreeMap<PeeringRelationId, BTreeSet<bee_core::routing::CidrPrefix>>,
) -> u64 {
    let mut conflicts = 0u64;
    for (relation, prefix) in relation_routes {
        let parents = governance_parents.get(&relation);
        let covered_by_same_relation_parent = parents.is_some_and(|parents| {
            parents
                .iter()
                .any(|parent| parent.prefix_len() < prefix.prefix_len() && parent.contains(prefix.addr()))
        });
        let main_overlap = !private_table
            && routes.iter().any(|other| {
                other.overlaps(&prefix)
                    && !(covered_by_same_relation_parent && parents.is_some_and(|parents| parents.contains(other)))
            });
        if route_conflicts(prefix, local, endpoints)
            || addresses.keys().any(|address| prefix.contains(*address))
            || main_overlap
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

/// 将治理访问规则明确授权的目的前缀放入实例实际使用的路由表；仅接受管理员授权范围内、
/// 不覆盖本机地址或底层端点、且不与已有主表/路由计划前缀重叠的前缀。
#[allow(clippy::too_many_arguments)]
fn install_governance_routes(
    prefixes: impl IntoIterator<Item = bee_core::routing::CidrPrefix>,
    routes: &mut BTreeSet<bee_core::routing::CidrPrefix>,
    peering_routes: &mut BTreeSet<bee_core::routing::CidrPrefix>,
    local: &[IpAddr],
    addresses: &BTreeMap<IpAddr, NodeId>,
    endpoints: &BTreeSet<IpAddr>,
    plan_lan_prefixes: &BTreeSet<bee_core::routing::CidrPrefix>,
    private_table: bool,
    permitted: impl Fn(bee_core::routing::CidrPrefix) -> bool,
) -> (u64, bool) {
    let mut conflicts = 0u64;
    let mut applied = false;
    for prefix in prefixes {
        let conflict = prefix.is_default()
            || !prefix.routable()
            || route_conflicts(prefix, local, endpoints)
            || addresses.keys().any(|address| prefix.contains(*address))
            || routes.iter().any(|other| other.overlaps(&prefix))
            || plan_lan_prefixes.iter().any(|other| other.overlaps(&prefix));
        if !permitted(prefix) || conflict {
            conflicts = conflicts.saturating_add(1);
            continue;
        }
        applied = true;
        if private_table {
            peering_routes.insert(prefix);
        } else {
            routes.insert(prefix);
        }
    }
    (conflicts, applied)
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
            pool_routes: BTreeSet::new(),
            locals: BTreeSet::new(),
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
        // 精确 Guest 源路由不能留在即将被 fence 撤下的本机源地址之后；先回收它们，
        // 避免 Network 守卫留下过期内核状态。
        node.withdraw_guest_gateway_routes();
        self.locals.clear();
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
        wall: u64,
        now: u64,
    ) -> Result<bool> {
        let deadline = Instant::now() + TIMEOUT;
        let endpoints = node.host_endpoints()?;
        let member_routes: BTreeSet<bee_core::routing::CidrPrefix> = addresses
            .iter()
            .filter(|(_, owner)| **owner != node.id())
            .map(|(ip, _)| host_prefix(*ip))
            .collect();
        let mut routes = member_routes.clone();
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
        let mut plan_lan_prefixes = BTreeSet::new();
        let mut blocked = BTreeSet::new();
        if let Some(plan) = node.routing_plan() {
            // 业务下一跳来自原始计划，宿主拒绝的转接前缀也不得经池路由重新引入。
            blocked.extend(plan.routes.iter().copied());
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
            for prefix in &plan.masquerade {
                if !prefix.is_default() {
                    plan_lan_prefixes.insert(*prefix);
                }
            }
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
        // 导入前缀和治理授权目的前缀进入该表并由策略规则选择；否则保持旧行为写入主表。
        let policy_table = self.routes.peering_table();
        let mut peering_routes = BTreeSet::new();
        // 已有源地址的回包应先查本实例的私有表，不能被另一实例的主表路由截走。
        let peering_sources = if policy_table.is_some() {
            local.iter().copied().map(host_prefix).collect()
        } else {
            BTreeSet::new()
        };
        let governance_by_relation = node.peering_access_target_prefixes_by_relation(wall);
        let governance_prefixes = governance_by_relation
            .values()
            .flatten()
            .copied()
            .collect::<BTreeSet<_>>();
        let (governance_conflicts, governance_applied) = install_governance_routes(
            governance_prefixes,
            &mut routes,
            &mut peering_routes,
            local,
            addresses,
            &endpoints,
            &plan_lan_prefixes,
            policy_table.is_some(),
            |prefix| self.routes.host_route_permitted(prefix),
        );
        conflicting = conflicting.saturating_add(governance_conflicts);
        let applied_governance: BTreeMap<PeeringRelationId, BTreeSet<bee_core::routing::CidrPrefix>> =
            governance_by_relation
                .into_iter()
                .filter_map(|(relation, prefixes)| {
                    let applied = prefixes
                        .into_iter()
                        .filter(|prefix| {
                            if policy_table.is_some() {
                                peering_routes.contains(prefix)
                            } else {
                                routes.contains(prefix)
                            }
                        })
                        .collect::<BTreeSet<_>>();
                    (!applied.is_empty()).then_some((relation, applied))
                })
                .collect();
        let (relation_routes, relation_rejected) = node.peering_relation_host_routes_by_relation(node.clock_wall);
        let applied_peering_routes = !relation_routes.is_empty() || (policy_table.is_some() && governance_applied);
        conflicting = conflicting.saturating_add(relation_rejected as u64);
        conflicting = conflicting.saturating_add(import_relation_routes_scoped(
            &mut routes,
            &mut peering_routes,
            relation_routes,
            local,
            addresses,
            &endpoints,
            policy_table.is_some(),
            &applied_governance,
        ));
        // 池只用于宿主引流。保留原有成员、Guest 与跨网业务判定，不生成下一跳。
        let realm = node.config_realm();
        let mut pools = node
            .management_state()
            .filter(|_| node.management_ready())
            .into_iter()
            .flat_map(|state| state.iter_pools())
            .take(VIEW_CAPACITY + 1)
            .collect::<Vec<_>>();
        if pools.len() > VIEW_CAPACITY {
            pools.clear();
        }
        pools.retain(|p| Some(p.realm) == realm);
        blocked.extend(
            routes
                .difference(&member_routes)
                .chain(&peering_routes)
                .chain(&plan_lan_prefixes)
                .copied(),
        );
        let families = [local.iter().any(IpAddr::is_ipv4), local.iter().any(IpAddr::is_ipv6)];
        if blocked.len() > VIEW_CAPACITY || bee_core::ipam::validate_pools(&pools).is_err() {
            pools.clear();
        }
        let pool_routes = self.routes.host_pool_routes(
            pools
                .into_iter()
                .filter_map(|p| bee_core::routing::CidrPrefix::new(p.address, p.prefix_len).ok()),
            blocked,
            |prefix| {
                families[usize::from(prefix.addr().is_ipv6())]
                    && !bee_platform::host::guard::contains_endpoint(prefix, &endpoints)
            },
        );
        if !pool_routes.is_empty() {
            routes.retain(|route| {
                !pool_routes
                    .range(..=*route)
                    .next_back()
                    .is_some_and(|pool| pool.covers(route))
            });
            routes.extend(&pool_routes);
        }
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
        if Instant::now() >= deadline {
            self.verified = false;
            node.withdraw_address_forwarding();
            return Err(Error::Host(HostError::CheckDeadline));
        }
        // 相同内核前缀从池路由切换为普通路由时，也要重新核对 Guest 回程例外。
        let changed = self.routes.version() != Some(desired.version) || self.pool_routes != pool_routes;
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
            self.invalidate_check(node);
            self.endpoints = endpoints.clone();
            self.next_check = 0;
        }
        if changed {
            if self.locals.iter().any(|address| !desired.addresses.contains(address)) {
                node.withdraw_guest_gateway_routes();
            }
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
                .apply_host_with_pools(&desired, &pool_routes, &endpoints, deadline)
                .inspect_err(|_| {
                    self.verified = false;
                    node.withdraw_address_forwarding();
                })?;
            self.pool_routes = pool_routes;
            self.locals = desired.addresses.clone();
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

    fn invalidate_check(&mut self, node: &mut Node) {
        self.verified = false;
        self.check_generation = self.check_generation.wrapping_add(1);
        node.withdraw_address_forwarding();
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
        let relation = PeeringRelationId::from_bytes([1; 32]).unwrap();
        let endpoint: IpAddr = "10.9.0.1".parse().unwrap();
        let local = vec!["10.1.0.1".parse().unwrap()];
        let addresses = BTreeMap::from([("10.1.0.2".parse().unwrap(), [1; 32])]);
        let mut routes = BTreeSet::new();
        let mut peering = BTreeSet::new();
        assert_eq!(
            import_relation_routes_scoped(
                &mut routes,
                &mut peering,
                [(relation, prefix)],
                &local,
                &addresses,
                &BTreeSet::from([endpoint]),
                false,
                &BTreeMap::new(),
            ),
            0
        );
        assert!(routes.contains(&prefix) && peering.is_empty());

        let mut routes = BTreeSet::new();
        let mut peering = BTreeSet::new();
        assert_eq!(
            import_relation_routes_scoped(
                &mut routes,
                &mut peering,
                [(relation, prefix)],
                &["10.9.0.3".parse().unwrap()],
                &addresses,
                &BTreeSet::from([endpoint]),
                false,
                &BTreeMap::new(),
            ),
            1
        );
        assert!(routes.is_empty() && peering.is_empty());
        assert_eq!(
            import_relation_routes_scoped(
                &mut routes,
                &mut peering,
                [(relation, prefix)],
                &local,
                &BTreeMap::from([("10.9.0.3".parse().unwrap(), [1; 32])]),
                &BTreeSet::from([endpoint]),
                false,
                &BTreeMap::new(),
            ),
            1
        );
        assert_eq!(
            import_relation_routes_scoped(
                &mut routes,
                &mut peering,
                [(relation, prefix)],
                &local,
                &addresses,
                &BTreeSet::from(["10.9.0.3".parse().unwrap()]),
                false,
                &BTreeMap::new(),
            ),
            1
        );

        let parent = bee_core::routing::CidrPrefix::new("10.9.0.0".parse().unwrap(), 24).unwrap();
        routes.insert(parent);
        let mut peering = BTreeSet::new();
        assert_eq!(
            import_relation_routes_scoped(
                &mut routes,
                &mut peering,
                [(relation, prefix)],
                &local,
                &addresses,
                &BTreeSet::new(),
                false,
                &BTreeMap::new(),
            ),
            1
        );
        let mut routes = BTreeSet::from([parent]);
        assert_eq!(
            import_relation_routes_scoped(
                &mut routes,
                &mut peering,
                [(relation, prefix)],
                &local,
                &addresses,
                &BTreeSet::new(),
                true,
                &BTreeMap::new(),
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
        let (tun, _peer) = Tun::test_pair().unwrap();
        let mut host = HostIo::new(Routes::new(std::process::id(), 1, "test").unwrap(), tun);
        host.verified = true;
        host.invalidate_check(node);
        assert!(!host.verified);
        assert_eq!(host.check_generation, 1);
        assert!(node.kernel_route_version().is_none());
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
        host.invalidate_check(node);
        assert_eq!(host.check_generation, 2);
        while host.check_pending {
            host.poll_host_check(node).unwrap();
            std::thread::yield_now();
        }
        assert!(!host.verified);
        assert!(!node.managed_business_ready());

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
        assert!(!host.verified);
        assert!(!node.managed_business_ready());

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
