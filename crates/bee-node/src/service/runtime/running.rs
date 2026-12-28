//! 运行中的代理、Exposure 和退役任务表。
use crate::Node;
use crate::management_rpc::{ExposureStatus, ProxyBackendStatus, ProxyStatus};
use bee_core::{Error, Result, RpcFailure};
use std::{
    collections::BTreeMap,
    net::{SocketAddr, TcpListener},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Closing a proxy may await an owned namespace connect; maintenance must keep running.
#[derive(Default)]
pub(super) struct RetiringProxies {
    tasks: Vec<tokio::task::JoinHandle<std::io::Result<()>>>,
}
impl RetiringProxies {
    fn full(&self) -> bool {
        self.tasks.len() >= 32
    }
    fn retire(&mut self, proxy: crate::service::tcp::Proxy) {
        proxy.cancel();
        self.tasks.push(tokio::spawn(async move { proxy.close_async().await }));
    }
    pub(super) async fn reap(&mut self, all: bool) -> Result<()> {
        let mut result = Ok(());
        let tasks = std::mem::take(&mut self.tasks);
        for task in tasks {
            if all || task.is_finished() {
                match task.await {
                    Ok(closed) => result = result.and(closed.map_err(Error::from)),
                    Err(_) => result = Err(Error::ServiceRuntime(bee_core::ServiceRuntimeError::ProxyCleanupFailed)),
                }
            } else {
                self.tasks.push(task);
            }
        }
        result
    }
}

pub(super) struct ManagedProxy {
    pub(super) family6: bool,
    pub(super) proxy: crate::service::tcp::Proxy,
    pub(super) plan: crate::service::proxy::Plan,
}
impl ManagedProxy {
    pub(super) fn apply(&mut self, plan: crate::service::proxy::Plan, deadline: Instant) {
        // 服务定义换虚拟端口后，plan 的监听地址也会变。运行表里的监听仍然绑在旧地址上，
        // 不能把新地址当成已挂载且不存在的走私；旧真实监听留到管理员显式 stop/start 才换代。
        // 不转发、不授权新后端，也不记录未绑定的地址。
        if plan.listen != self.plan.listen {
            self.proxy.disable();
            return;
        }
        let outcome = if plan.backends == self.plan.backends {
            // The new plan is already authorized; a new allow head need not reset a pinned flow.
            self.proxy
                .renew(deadline)
                .or_else(|_| self.proxy.authorize(plan.backends.clone(), deadline))
        } else {
            self.proxy.authorize(plan.backends.clone(), deadline)
        };
        match outcome {
            Ok(()) => self.plan = plan,
            Err(_) => self.proxy.disable(),
        }
    }
}
pub(super) fn dns_listeners<'a>(
    node: &Node,
    proxies: &'a BTreeMap<[u8; 16], ManagedProxy>,
) -> impl Iterator<Item = ([u8; 16], SocketAddr)> + 'a {
    let available = !node.service_pending();
    proxies.iter().filter_map(move |(&id, managed)| {
        if !available {
            return None;
        }
        managed.proxy.published_listener().map(|addr| (id, addr))
    })
}

pub(super) fn maintain_proxies(node: &mut Node, proxies: &mut BTreeMap<[u8; 16], ManagedProxy>, wall: u64, now: u64) {
    for (service, managed) in proxies {
        match node.service_proxy_plan(*service, managed.family6, wall, now) {
            Ok(plan) if !plan.backends.is_empty() => {
                managed.apply(plan, Instant::now() + Duration::from_secs(2));
            }
            Err(Error::Rpc(RpcFailure::ServiceCommitBusy)) => managed.proxy.pause(),
            _ => managed.proxy.disable(),
        }
    }
}

pub(super) struct ManagedExposure {
    pub(super) proxy: crate::service::tcp::Proxy,
    pub(super) plan: crate::service::exposure::Plan,
}

pub(in crate::service) struct Running<'a> {
    proxies: &'a mut BTreeMap<[u8; 16], ManagedProxy>,
    exposures: &'a mut BTreeMap<[u8; 16], ManagedExposure>,
    retiring: &'a mut RetiringProxies,
    pub(in crate::service) host_io: bool,
    pub(in crate::service) startup_ready: bool,
}
impl<'a> Running<'a> {
    pub(super) fn new(
        proxies: &'a mut BTreeMap<[u8; 16], ManagedProxy>,
        exposures: &'a mut BTreeMap<[u8; 16], ManagedExposure>,
        retiring: &'a mut RetiringProxies,
        host_io: bool,
        #[cfg(target_os = "linux")] _guest: Option<&'a crate::service::guest::member::Member>,
    ) -> Self {
        Self {
            proxies,
            exposures,
            retiring,
            host_io,
            startup_ready: false,
        }
    }

    /// 提交可能改变授权的写入前先暂停，只有重新核验后才能恢复转发。
    pub(in crate::service) fn pause_forwarding(&self) {
        pause_proxies(self.proxies, self.exposures);
    }

    pub(super) fn with_startup_ready(mut self, ready: bool) -> Self {
        self.startup_ready = ready;
        self
    }

    /// 把一个本机代理加入运行表：容量、重复项、监听冲突、plan、监听能力和授权失败退役全部
    /// 沿用原有 legacy `proxy` 路径。监听地址与 backend 只由 `service_proxy_plan` 派生，
    /// 请求自报的地址族之外没有可选输入。
    pub(in crate::service) fn bind_proxy(
        &mut self,
        node: &mut Node,
        service: [u8; 16],
        family6: bool,
        wall: u64,
        now: u64,
    ) -> Result<SocketAddr> {
        if !self.host_io {
            return Err(Error::ServiceRuntime(
                bee_core::ServiceRuntimeError::ProxyRequiresHostMode,
            ));
        }
        if self.proxies.len() >= 16 || self.retiring.full() {
            return Err(Error::Rpc(RpcFailure::ServiceProxyCapacity));
        }
        if self.proxies.contains_key(&service) {
            return Err(Error::Rpc(RpcFailure::ServiceProxyResourceOrDuplicate));
        }
        let plan = node.service_proxy_plan(service, family6, wall, now)?;
        if self.proxies.values().any(|managed| managed.plan.listen == plan.listen) {
            return Err(Error::Rpc(RpcFailure::VipConflict));
        }
        let listen = plan.listen;
        let listener = TcpListener::bind(listen).map_err(|error| match error.kind() {
            std::io::ErrorKind::AddrNotAvailable => Error::Rpc(RpcFailure::ServiceProxyVipUnavailable),
            std::io::ErrorKind::AddrInUse => Error::Rpc(RpcFailure::ServiceProxyAddressConflict),
            _ => Error::from(error),
        })?;
        let proxy = crate::service::tcp::Proxy::start(listener, crate::service::tcp::Limits::default())?;
        if !plan.backends.is_empty()
            && let Err(error) = proxy.authorize(plan.backends.clone(), Instant::now() + Duration::from_secs(2))
        {
            self.retiring.retire(proxy);
            return Err(error.into());
        }
        self.proxies.insert(service, ManagedProxy { family6, proxy, plan });
        Ok(listen)
    }

    /// 把一项移出代理运行表并交给既有退役队列；已经在表外时返回 `false`，不做任何事。
    pub(in crate::service) fn stop_proxy(&mut self, service: [u8; 16]) -> bool {
        match self.proxies.remove(&service) {
            Some(removed) => {
                self.retiring.retire(removed.proxy);
                true
            }
            None => false,
        }
    }

    /// 把一个已声明的 Exposure 加入运行表：容量、重复、监听冲突、plan、来源、期限、原生
    /// permit 和失败关闭全部沿用既有 `expose` 路径。
    ///
    /// `scope` 只在 typed 入口给出，它是本次授权使用的精确服务；plan 从租约解析出的服务与之
    /// 不同就拒绝，不为一个已授权的 ExposureID 绑定另一项服务的监听。legacy 入口传 `None`。
    pub(in crate::service) fn bind_exposure(
        &mut self,
        node: &mut Node,
        id: [u8; 16],
        scope: Option<[u8; 16]>,
        wall: u64,
        now: u64,
    ) -> Result<SocketAddr> {
        if !self.host_io {
            return Err(Error::Service(bee_core::ServiceError::ExposureRequiresHostMode));
        }
        if self.exposures.len() >= 16 || self.retiring.full() || self.exposures.contains_key(&id) {
            return Err(Error::Service(bee_core::ServiceError::ExposureResourceOrDuplicate));
        }
        let plan = node.exposure_plan(id, wall, now)?;
        if scope.is_some_and(|scope| scope != plan.lease.service) {
            return Err(Error::Rpc(RpcFailure::ExposureVersionChanged));
        }
        if self
            .exposures
            .values()
            .any(|exposure| exposure.plan.lease.listen == plan.lease.listen)
        {
            return Err(Error::Service(bee_core::ServiceError::ExposureListenConflict));
        }
        let proxy = exposure_proxy(node, &plan)?;
        let deadline = match exposure_deadline(&plan, now) {
            Ok(deadline) => deadline,
            Err(error) => {
                self.retiring.retire(proxy);
                return Err(error);
            }
        };
        if let Err(error) = proxy.authorize(plan.backends.clone(), deadline) {
            self.retiring.retire(proxy);
            return Err(error.into());
        }
        let listen = plan.lease.listen;
        self.exposures.insert(id, ManagedExposure { proxy, plan });
        Ok(listen)
    }
    /// 把一项移出运行表；已经在表外时原样返回。
    pub(in crate::service) fn stop_exposure(&mut self, id: [u8; 16]) {
        retire_exposure(&mut *self.exposures, &mut *self.retiring, id);
    }

    pub(in crate::service) fn proxy(&self, service: &[u8; 16]) -> Option<ProxyStatus> {
        let managed = self.proxies.get(service)?;
        let stats = managed.proxy.stats();
        Some(ProxyStatus {
            service: *service,
            running: true,
            listen: Some(managed.plan.listen),
            active: Some(stats.active),
            accepted: Some(stats.accepted),
            rejected: Some(stats.rejected),
            bytes: Some(stats.bytes),
            selections: Some(stats.backend_selections),
            healthy: Some(stats.healthy_backends),
            backends: Some(
                stats
                    .backends
                    .iter()
                    .map(|backend| ProxyBackendStatus {
                        addr: backend.addr,
                        healthy: backend.healthy,
                        selected: backend.selected,
                    })
                    .collect(),
            ),
        })
    }
    /// 该 Exposure 当前的运行项；未运行时为 `None`。
    pub(in crate::service) fn exposure(&self, id: &[u8; 16]) -> Option<ExposureStatus> {
        let entry = self.exposures.get(id)?;
        let stats = entry.proxy.stats();
        Some(ExposureStatus {
            exposure: *id,
            service: entry.plan.lease.service,
            running: true,
            listening: true,
            listen: Some(entry.plan.lease.listen),
            active: Some(stats.active),
            accepted: Some(stats.accepted),
            rejected: Some(stats.rejected),
            bytes: Some(stats.bytes),
            selections: Some(stats.backend_selections),
        })
    }
    /// 运行项租约声明的服务资源；未运行时为 `None`。
    pub(in crate::service) fn exposure_service(&self, id: &[u8; 16]) -> Option<[u8; 16]> {
        self.exposures.get(id).map(|entry| entry.plan.lease.service)
    }
}

fn exposure_deadline(plan: &crate::service::exposure::Plan, now: u64) -> Result<Instant> {
    let expiry = UNIX_EPOCH
        .checked_add(Duration::from_secs(plan.expires))
        .ok_or(Error::Rpc(RpcFailure::InvalidArgument))?;
    let left = expiry
        .duration_since(SystemTime::now())
        .map_err(|_| Error::Rpc(RpcFailure::ExposureExpired))?;
    Ok(Instant::now()
        + left
            .min(Duration::from_millis(500))
            .min(Duration::from_millis(plan.deadline.saturating_sub(now))))
}

pub(super) fn maintain_exposures(
    node: &mut Node,
    entries: &mut BTreeMap<[u8; 16], ManagedExposure>,
    wall: u64,
    now: u64,
    retired: &mut RetiringProxies,
) {
    let old = std::mem::take(entries);
    for (id, mut entry) in old {
        let valid = (|| -> Result<()> {
            let plan = node.exposure_plan(id, wall, now)?;
            if plan.object != entry.plan.object || plan.lease != entry.plan.lease {
                return Err(Error::Rpc(RpcFailure::ExposureVersionChanged));
            }
            let deadline = exposure_deadline(&plan, now)?;
            if plan.backends == entry.plan.backends {
                entry
                    .proxy
                    .renew(deadline)
                    .or_else(|_| entry.proxy.authorize(plan.backends.clone(), deadline))?;
            } else {
                entry.proxy.authorize(plan.backends.clone(), deadline)?;
            }
            entry.plan = plan;
            Ok(())
        })();
        match valid {
            Ok(()) => {
                entries.insert(id, entry);
            }
            Err(Error::Rpc(RpcFailure::ServiceCommitBusy)) => {
                entry.proxy.pause();
                entries.insert(id, entry);
            }
            Err(_) => {
                retired.retire(entry.proxy);
            }
        }
    }
}

pub(super) fn pause_proxies(
    proxies: &BTreeMap<[u8; 16], ManagedProxy>,
    exposures: &BTreeMap<[u8; 16], ManagedExposure>,
) {
    for proxy in proxies.values() {
        proxy.proxy.pause();
    }
    for exposure in exposures.values() {
        exposure.proxy.pause();
    }
}

pub(super) fn exposure_proxy(node: &Node, plan: &crate::service::exposure::Plan) -> Result<crate::service::tcp::Proxy> {
    let limits = crate::service::tcp::Limits {
        max_connections: usize::from(plan.lease.connection_limit),
        bytes_per_second: u64::from(plan.lease.rate),
        sources: plan.lease.sources.clone(),
        ..crate::service::tcp::Limits::default()
    };
    #[cfg(windows)]
    if !plan.lease.listen.ip().is_loopback() {
        let index = node
            .transports
            .sockets
            .iter()
            .position(|socket| {
                socket
                    .local_addr()
                    .is_ok_and(|local| local.ip() == plan.lease.listen.ip())
            })
            .ok_or(Error::Service(bee_core::ServiceError::ExposureNativeContextMismatch))?;
        let udp = &node.transports.sockets[index];
        let permit = node.native_io.exposure_permit(udp)?;
        let listener = crate::stream::native_listener(&permit, udp, plan.lease.listen)?;
        return Ok(crate::service::tcp::Proxy::start_native_host(listener, limits)?);
    }
    #[cfg(target_os = "linux")]
    if let Some(permit) = &node.native_io.native {
        if permit.network_id() != node.trust.network || permit.local_node_id() != node.id() {
            return Err(Error::Service(bee_core::ServiceError::ExposureNativeContextMismatch));
        }
        let listener = crate::native::tcp::GuardedListener::bind(permit.clone(), plan.lease.listen)?;
        return Ok(crate::service::tcp::Proxy::start_native_host(listener, limits)?);
    }
    if !plan.lease.listen.ip().is_loopback() {
        return Err(Error::Service(
            bee_core::ServiceError::ServiceExposureRealNetworkPermitRequired,
        ));
    }
    let listener = TcpListener::bind(plan.lease.listen)?;
    Ok(crate::service::tcp::Proxy::start(listener, limits)?)
}

/// 把一项移出运行表并交给既有退役队列；已经在表外时不做任何事。
pub(super) fn retire_exposure(
    exposures: &mut BTreeMap<[u8; 16], ManagedExposure>,
    retiring: &mut RetiringProxies,
    id: [u8; 16],
) -> bool {
    match exposures.remove(&id) {
        Some(removed) => {
            retiring.retire(removed.proxy);
            true
        }
        None => false,
    }
}
