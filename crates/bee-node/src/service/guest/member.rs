//! Member-only Guest TUN/proxy seam; the ordinary Member bridge remains separate.
use super::super::{runtime::hex, tcp};
use super::{budget::Ledger, host::Host, l3_member::MemberL3, mapping};
use crate::Node;
use crate::member_control::{LocalGuestBinding, LocalGuestStatus};
use bee_core::{NodeId, Result};
use bee_platform::host::guest::{Device, Network};
use bee_platform::host::policy::Config;
use bee_platform::tun::{MTU, Tun, create_exclusive_with_mtu};
use std::{
    collections::{
        BTreeMap, BTreeSet,
        btree_map::{Entry, OccupiedEntry},
    },
    net::SocketAddr,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
type Key = ([u8; 32], usize, bool);
type Owned = ([u8; 32], usize);

/// A binding accepted after the pre-configuration snapshot has no owned addresses yet.
fn servable(configured: &BTreeSet<Owned>, owned: Owned) -> bool {
    configured.contains(&owned)
}

fn renew_proxy(entry: OccupiedEntry<'_, Key, tcp::Proxy>, backend: SocketAddr) {
    if mapping::renew(entry.get(), backend).is_err() {
        entry.remove().cancel();
    }
}
pub(in crate::service) struct Member {
    host: Option<Host>,
    l3: Option<MemberL3>,
    policy: Config,
    reading: bool,
    tun: Tun,
    device: Device,
    proxies: BTreeMap<Key, tcp::Proxy>,
    next: u64,
    networks: BTreeMap<Owned, Network>,
}
impl Member {
    pub fn open(
        node: &Node,
        bind: Option<SocketAddr>,
        l3_bind: Vec<SocketAddr>,
        budget: Option<Ledger>,
        policy: Config,
        l3_targets: BTreeMap<NodeId, SocketAddr>,
    ) -> Result<Self> {
        if bind.is_none() && l3_bind.is_empty() {
            return Err(bee_core::Error::Invalid("GUEST_BIND_REQUIRED"));
        }
        let host = match bind {
            Some(bind) => {
                let budget = budget.ok_or(bee_core::Error::Invalid("GUEST_BUDGET_REQUIRED"))?;
                #[cfg(target_os = "linux")]
                {
                    match &node.native_io.native {
                        Some(permit) => Some(Host::bind_native(node, permit, bind, budget)?),
                        None => Some(Host::bind_with_budget(bind, || Ok(budget))?),
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    Some(Host::bind_with_budget(bind, || Ok(budget))?)
                }
            }
            None => None,
        };
        let l3 = (!l3_bind.is_empty())
            .then(|| MemberL3::bind(node, l3_bind, l3_targets))
            .transpose()?;
        // Guest 通道没有协商 MTU，保持 IPv6 最低值。
        let file = create_exclusive_with_mtu("bee-guest0", false, MTU)?;
        let device = Device::current()?;
        let tun = Tun::from_file(file, "bee-guest0", device.index(), false)?;
        Ok(Self {
            host,
            l3,
            policy,
            reading: false,
            tun,
            device,
            proxies: BTreeMap::new(),
            next: 0,
            networks: BTreeMap::new(),
        })
    }
    pub(crate) fn poll_ready(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        if !self.reading {
            return std::task::Poll::Pending;
        }
        let mut readiness = crate::runtime::Readiness::default();
        if let Some(host) = &mut self.host {
            readiness.add(host.poll_ready(cx));
        }
        if let Some(l3) = &mut self.l3 {
            // UDP discovery is driven by the runtime's bounded tick; readiness stays on the TUN.
            readiness.add(self.tun.poll_ready(cx));
            let _ = l3;
        } else {
            readiness.add(self.tun.poll_ready(cx));
        }
        readiness.finish()
    }

    pub fn pump(&mut self, node: &mut Node, wall: u64, now: u64) -> Result<()> {
        self.reading = false;
        let started = Instant::now();
        if let Some(host) = &mut self.host {
            host.poll(node, wall, now)?;
        }
        if node.management_pending() || node.service_pending() {
            for proxy in self.proxies.values() {
                proxy.pause();
            }
            return Ok(());
        }
        if let Some(l3) = &mut self.l3 {
            l3.poll_and_deliver(node, &mut self.tun, &self.policy, self.device, wall, now)?;
        }
        self.reading = true;
        // Reconcile synchronously: the namespace worker is joined, so a binding is never marked
        // configured before its routes exist, and retirement cannot race a replacement. The
        // runtime can wait here on mapping changes (each ip/ss command has a 500 ms deadline).
        // Moving this off the runtime requires an explicit pending state that keeps delivery
        // and proxy renewal paused until reconciliation completes and authorization is refreshed.
        let bindings = self.host.as_ref().map(Host::bindings).unwrap_or_default();
        let keys: BTreeSet<_> = bindings.iter().map(|b| (b.grant, b.index)).collect();
        let retired: Vec<_> = self
            .networks
            .keys()
            .filter(|key| !keys.contains(key))
            .copied()
            .collect();
        for key in retired {
            if let Some(mut network) = self.networks.remove(&key) {
                network.abort_sockets()?;
            }
        }

        let host_endpoints: Vec<_> = self
            .host
            .as_ref()
            .map(|host| host.endpoints().collect())
            .unwrap_or_default();
        for binding in &bindings {
            let key = (binding.grant, binding.index);
            if let Entry::Vacant(entry) = self.networks.entry(key) {
                let mut endpoints = node.host_endpoints()?;
                endpoints.extend(host_endpoints.iter().copied());
                match Network::open_current(self.device, binding.mapping, &self.policy, &endpoints) {
                    Ok(network) => {
                        entry.insert(network);
                    }
                    Err(error)
                        if matches!(
                            error,
                            bee_core::Error::Invalid("HOST_GUEST_ADDRESS_OUTSIDE")
                                | bee_core::Error::Host(
                                    bee_core::HostError::LocalConflict
                                        | bee_core::HostError::RouteConflict
                                        | bee_core::HostError::EndpointConflict,
                                )
                        ) =>
                    {
                        if let Some(host) = &mut self.host {
                            host.reject_binding(key, &error, node, wall, now);
                        }
                    }
                    Err(error) => return Err(error),
                }
            }
        }

        // Owned netlink commands may block; never deliver using the pre-configuration snapshot.
        let now = now.saturating_add(started.elapsed().as_millis() as u64);
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| bee_core::Error::Rpc(bee_core::RpcFailure::ProvisionClock))?
            .as_secs();
        if let Some(host) = &mut self.host {
            host.poll(node, wall, now)?;
        }
        let tun = &mut self.tun;
        if let Some(host) = &mut self.host {
            host.deliver_configured(
                |key| self.networks.contains_key(&key),
                |packet| tun.write_packet(packet),
            )?;
        }
        for _ in 0..32 {
            let Some(packet) = self.tun.read_packet()? else {
                break;
            };
            let handled = self
                .l3
                .as_mut()
                .is_some_and(|l3| l3.send_from_tun(node, &packet, wall, now));
            if !handled && let Some(host) = &mut self.host {
                let _ = host.send_ip(node, &packet, wall, now);
            }
        }
        if now < self.next {
            return Ok(());
        }
        self.next = now.saturating_add(100);
        let bindings = self.host.as_ref().map(Host::bindings).unwrap_or_default();
        let configured: BTreeSet<Owned> = self.networks.keys().copied().collect();
        let mut valid = BTreeSet::new();
        let node4 = node.business_ip(node.id(), false, wall);
        let node6 = node.business_ip(node.id(), true, wall);
        for binding in &bindings {
            if binding.cap.direction != 2 {
                continue;
            }
            let owned = (binding.grant, binding.index);
            // Deferred keys stay out of `valid`, so a late binding cannot adopt or keep a proxy.
            if !servable(&configured, owned) {
                continue;
            }
            for v6 in [false, true] {
                let Some(node_ip) = (if v6 { node6 } else { node4 }) else {
                    continue;
                };
                let key = (binding.grant, binding.index, v6);
                valid.insert(key);
                let (listen, backend) = if v6 {
                    (
                        SocketAddr::new(binding.mapping.member6().into(), binding.cap.port),
                        SocketAddr::new(node_ip, binding.cap.port),
                    )
                } else {
                    (
                        SocketAddr::new(binding.mapping.member4().into(), binding.cap.port),
                        SocketAddr::new(node_ip, binding.cap.port),
                    )
                };
                match self.proxies.entry(key) {
                    Entry::Occupied(entry) => renew_proxy(entry, backend),
                    Entry::Vacant(entry) => {
                        let proxy = mapping::proxy_current(listen, backend, binding.connections, binding.rate)?;
                        entry.insert(proxy);
                    }
                }
            }
        }
        let old = std::mem::take(&mut self.proxies);
        let mut retired = Vec::new();
        for (key, proxy) in old {
            if valid.contains(&key) {
                self.proxies.insert(key, proxy);
            } else {
                proxy.cancel();
                retired.push(proxy);
            }
        }
        drop(retired);
        Ok(())
    }
    pub(in crate::service) fn status(&self) -> LocalGuestStatus {
        let Some(host) = &self.host else {
            return LocalGuestStatus::Disabled {
                enabled: self.l3.is_some(),
                bindings: Vec::new(),
            };
        };
        let diagnostics = host.diagnostics();
        let last_error = diagnostics.2.map(str::to_owned);
        LocalGuestStatus::Enabled {
            enabled: true,
            listen: host.address().ok(),
            clients: diagnostics.0,
            active_flows: host.total_flows(),
            backpressure_drops: host.backpressure_drops(),
            rejected: diagnostics.1,
            last_error,
            tun: self.tun.name().to_owned(),
            bindings: host
                .bindings()
                .into_iter()
                .map(|binding| LocalGuestBinding {
                    grant: hex(&binding.grant),
                    index: binding.index,
                    guest: hex(&binding.guest),
                    direction: binding.cap.direction,
                    port: binding.cap.port,
                    guest4: binding.mapping.guest4(),
                    member4: binding.mapping.member4(),
                    guest6: binding.mapping.guest6(),
                    member6: binding.mapping.member6(),
                    proxies: self
                        .proxies
                        .keys()
                        .filter(|(grant, index, _)| *grant == binding.grant && *index == binding.index)
                        .count(),
                    healthy_backends: self
                        .proxies
                        .iter()
                        .filter(|((grant, index, _), _)| *grant == binding.grant && *index == binding.index)
                        .map(|(_, proxy)| proxy.stats().healthy_backends)
                        .sum(),
                })
                .collect(),
        }
    }
    /// 当前本机已配置的转发绑定，按 `(Grant 对象 ID, 能力项序号)` 报告。
    ///
    /// `Host::bindings` 是最近一次轮询 ready 的快照，可能含尚未进入 `networks` 的项（pending 会
    /// 提前退出，第二次 poll 也可能产生新项），因此与已安装的 `networks` 取交集。本函数不推进
    /// 时钟、不分配地址、不导出凭证，也不报告访客身份、映射、端口、其他能力项或 host 的全局
    /// 状态；配置已安装不保证可连通。
    pub(crate) fn resource_bindings(&self, resource: &[u8; 16]) -> Vec<([u8; 32], usize)> {
        self.host
            .as_ref()
            .map(Host::bindings)
            .unwrap_or_default()
            .into_iter()
            // 只有服务资源（kind 1）且已安装网络的项才真正被本机配置转发。
            .filter(|binding| {
                binding.cap.resource_kind == 1
                    && binding.cap.resource == *resource
                    && self.networks.contains_key(&(binding.grant, binding.index))
            })
            .map(|binding| (binding.grant, binding.index))
            .collect()
    }
    pub fn close(&mut self, node: &mut Node, wall: u64, now: u64) -> Result<()> {
        if let Some(host) = &mut self.host {
            host.close(node, wall, now);
        }
        if let Some(l3) = &mut self.l3 {
            l3.close();
        }
        for proxy in self.proxies.values() {
            proxy.cancel();
        }
        self.proxies.clear();
        let mut cleanup_error = None;
        for network in self.networks.values_mut() {
            if let Err(error) = network.abort_sockets() {
                eprintln!("GUEST_SOCKET_CLEANUP_FAILED:{error}");
                cleanup_error.get_or_insert(error);
            }
        }
        self.networks.clear();
        if let Some(error) = cleanup_error {
            return Err(error);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io,
        net::TcpListener,
        thread,
        time::{Duration, Instant},
    };

    #[test]
    fn failed_renewal_removes_proxy_and_releases_listener() -> io::Result<()> {
        let backend = TcpListener::bind("127.0.0.1:0")?;
        let backend_addr = backend.local_addr()?;
        // Keep release/rebind checks off the default loopback source address.
        let listener = TcpListener::bind("127.0.0.3:0")?;
        let address = listener.local_addr()?;
        let proxy = tcp::Proxy::start(listener, Default::default())?;
        mapping::renew(&proxy, backend_addr).unwrap();
        proxy.cancel();
        assert!(mapping::renew(&proxy, backend_addr).is_err());
        let key = ([0; 32], 0, false);
        let mut proxies = BTreeMap::from([(key, proxy)]);

        let Entry::Occupied(entry) = proxies.entry(key) else {
            panic!("proxy must exist before renewal");
        };
        renew_proxy(entry, backend_addr);

        assert!(!proxies.contains_key(&key));
        // `Proxy::cancel` only aborts its tasks and never joins them, so the accept task's
        // listener descriptor is closed at a later scheduler point; rebinding must wait for
        // that release, but only for a bounded time.
        const REBIND_WAIT: Duration = Duration::from_secs(1);
        const REBIND_STEP: Duration = Duration::from_millis(10);
        let deadline = Instant::now() + REBIND_WAIT;
        let released = loop {
            match TcpListener::bind(address) {
                Ok(listener) => break listener,
                // Only a still-closing descriptor is retried; every other fault fails here.
                Err(error) if error.kind() == io::ErrorKind::AddrInUse && Instant::now() < deadline => {
                    thread::sleep(REBIND_STEP);
                }
                Err(error) => {
                    panic!("listener {address} was not released within {REBIND_WAIT:?}: {error}")
                }
            }
        };
        let replacement = tcp::Proxy::start(released, Default::default())?;
        mapping::renew(&replacement, backend_addr).unwrap();
        proxies.insert(key, replacement);
        assert!(proxies.contains_key(&key));
        Ok(())
    }

    #[test]
    fn healthy_renewal_preserves_proxy_and_listener() -> io::Result<()> {
        let backend = TcpListener::bind("127.0.0.1:0")?;
        let backend_addr = backend.local_addr()?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let proxy = tcp::Proxy::start(listener, Default::default())?;
        mapping::renew(&proxy, backend_addr).unwrap();
        let key = ([0; 32], 0, false);
        let mut proxies = BTreeMap::from([(key, proxy)]);
        let original = &proxies[&key] as *const tcp::Proxy;

        let Entry::Occupied(entry) = proxies.entry(key) else {
            panic!("proxy must exist before renewal");
        };
        renew_proxy(entry, backend_addr);

        assert!(std::ptr::eq(original, &proxies[&key]));
        assert_eq!(TcpListener::bind(address).unwrap_err().kind(), io::ErrorKind::AddrInUse);
        Ok(())
    }

    #[test]
    fn late_binding_defers_its_proxy_until_the_owned_network_exists() {
        let late = ([3; 32], 0);
        let mut configured = BTreeSet::new();
        assert!(!servable(&configured, late));
        configured.insert(late);
        assert!(servable(&configured, late));
        assert!(!servable(&configured, ([4; 32], 0)));
    }
}
