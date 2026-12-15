//! 常驻成员运行时，在部署方指定的 namespace 中运行。
mod network;
mod transit;
use super::{bridge::Bridge, member_config, *};
#[cfg(test)]
use crate::Limits;
use bee_core::NodeId;
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    io::{BufRead, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::mpsc;
const MAX_JSON: usize = 64 * 1024;
fn bad() -> Error {
    Error::Invalid("BAD_SERVICE_CONFIG_OR_COMMAND")
}
/// legacy `proxy` 命令原先把运行表容量与重复项共用一个拒绝文本。共享启动路径把两者拆开后，
/// legacy 入口在这里还原原响应，触发条件与位置不变；typed 入口自己映射。
fn legacy_proxy_error(error: Error) -> Error {
    match error {
        Error::Invalid("SERVICE_PROXY_CAPACITY") => {
            Error::Invalid("SERVICE_PROXY_RESOURCE_OR_DUPLICATE")
        }
        other => other,
    }
}
pub(super) fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v.get(k).and_then(Value::as_str).ok_or_else(bad)
}
pub(super) fn number(v: &Value, k: &str) -> Result<u64> {
    v.get(k).and_then(Value::as_u64).ok_or_else(bad)
}
pub(super) fn keys(v: &Value, allowed: &[&str]) -> Result<()> {
    let o = v.as_object().ok_or_else(bad)?;
    if o.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(bad());
    }
    Ok(())
}
pub(super) fn decode<const N: usize>(v: &str) -> Result<[u8; N]> {
    crate::management_rpc::decode(v).map_err(|_| bad())
}
pub(super) use crate::management_rpc::hex;
pub(super) fn wall() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| bad())?
        .as_secs())
}
pub(super) fn emit(value: Value) -> Result<()> {
    super::output::emit(value)
}

pub(crate) fn startup_stage(stage: &'static str) {
    static ENABLED: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
        std::env::var_os("BEE_MEMBER_STARTUP_TRACE").is_some_and(|value| value == "1")
    });
    if *ENABLED && let Ok(at) = SystemTime::now().duration_since(UNIX_EPOCH) {
        // 在调用点取样，便于与同一主机的内核路由、ICMP 时间戳对照。
        super::output::emit_best_effort(
            json!({"event":"member_startup","stage":stage,"unix_us":at.as_micros()}),
        );
    }
}
fn notify_systemd_ready() -> Result<()> {
    use std::os::{
        linux::net::SocketAddrExt,
        unix::{
            ffi::OsStrExt,
            net::{SocketAddr, UnixDatagram},
        },
    };

    let Some(address) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    let socket_address = match address.as_bytes().split_first() {
        Some((&b'@', name)) if !name.is_empty() => SocketAddr::from_abstract_name(name)?,
        Some((&b'/', _)) => SocketAddr::from_pathname(Path::new(&address))?,
        _ => return Err(Error::Invalid("BAD_NOTIFY_SOCKET")),
    };
    let socket = UnixDatagram::unbound()?;
    socket.set_nonblocking(true)?;
    socket.send_to_addr(b"READY=1", &socket_address)?;
    Ok(())
}

fn reply_to(reply: tokio::sync::oneshot::Sender<Value>, result: Result<Value>) {
    let value =
        result.unwrap_or_else(|error| json!({"event":"command_error","reason":error.to_string()}));
    let _ = reply.send(value);
}

struct Signals {
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
}

impl Signals {
    fn new() -> std::io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
        })
    }
}

async fn stop_signal(signals: &mut Signals) {
    tokio::select! {
        _ = signals.interrupt.recv() => {},
        _ = signals.terminate.recv() => {},
    }
}

fn body(v: &Value) -> Result<Vec<u8>> {
    let h = text(v, "body")?;
    if h.len() > 1250
        || h.len() % 2 != 0
        || !h
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(bad());
    }
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).map_err(|_| bad()))
        .collect()
}

pub(super) fn commands() -> mpsc::Receiver<Option<Vec<u8>>> {
    let (tx, rx) = mpsc::channel(16);
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        let mut input = stdin.lock();
        loop {
            let mut b = Vec::new();
            match input
                .by_ref()
                .take(MAX_JSON as u64 + 1)
                .read_until(b'\n', &mut b)
            {
                Ok(0) | Err(_) => {
                    let _ = tx.blocking_send(None);
                    break;
                }
                Ok(_) if b.len() > MAX_JSON => {
                    let _ = tx.blocking_send(None);
                    break;
                }
                Ok(_) => {
                    if tx.blocking_send(Some(b)).is_err() {
                        break;
                    }
                }
            }
        }
    });
    rx
}

/// Wait for readiness, a command, or maintenance. A received command is retained
/// until the next bounded command batch; cancelling this wait never drops bytes.
pub(super) async fn wait(
    commands: &mut mpsc::Receiver<Option<Vec<u8>>>,
    commands_enabled: bool,
    delay: Duration,
    poll: impl FnMut(&mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>>,
) -> Result<Option<Option<Vec<u8>>>> {
    tokio::select! {
        command = commands.recv(), if commands_enabled => Ok(Some(command.flatten())),
        ready = std::future::poll_fn(poll) => { ready?; Ok(None) },
        _ = tokio::time::sleep(delay) => Ok(None),
    }
}

/// Closing a proxy may await an owned namespace connect; maintenance must keep running.
#[derive(Default)]
struct RetiringProxies {
    tasks: Vec<tokio::task::JoinHandle<std::io::Result<()>>>,
}
impl RetiringProxies {
    fn full(&self) -> bool {
        self.tasks.len() >= 32
    }
    fn retire(&mut self, proxy: super::tcp::Proxy) {
        proxy.cancel();
        self.tasks
            .push(tokio::spawn(async move { proxy.close_async().await }));
    }
    async fn reap(&mut self, all: bool) -> Result<()> {
        let mut result = Ok(());
        let tasks = std::mem::take(&mut self.tasks);
        for task in tasks {
            if all || task.is_finished() {
                match task.await {
                    Ok(closed) => result = result.and(closed.map_err(Error::from)),
                    Err(_) => result = Err(Error::Invalid("PROXY_CLEANUP_FAILED")),
                }
            } else {
                self.tasks.push(task);
            }
        }
        result
    }
}

struct ManagedProxy {
    family6: bool,
    proxy: super::tcp::Proxy,
    plan: super::proxy::Plan,
}
impl ManagedProxy {
    fn apply(&mut self, plan: super::proxy::Plan, deadline: Instant) {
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
fn maintain_proxies(
    node: &mut Node,
    proxies: &mut std::collections::BTreeMap<[u8; 16], ManagedProxy>,
    wall: u64,
    now: u64,
) {
    for (service, managed) in proxies {
        match node.service_proxy_plan(*service, managed.family6, wall, now) {
            Ok(plan) if !plan.backends.is_empty() => {
                managed.apply(plan, Instant::now() + Duration::from_secs(2));
            }
            Err(Error::Invalid("SERVICE_COMMIT_BUSY")) => managed.proxy.pause(),
            _ => managed.proxy.disable(),
        }
    }
}

struct ManagedExposure {
    proxy: super::tcp::Proxy,
    plan: super::exposure::Plan,
}

/// 管理 RPC 使用的运行表及本机业务交付能力。
pub(super) struct Running<'a> {
    proxies: &'a mut std::collections::BTreeMap<[u8; 16], ManagedProxy>,
    exposures: &'a mut std::collections::BTreeMap<[u8; 16], ManagedExposure>,
    retiring: &'a mut RetiringProxies,
    host_io: bool,
    guest: Option<&'a super::guest::member::Member>,
}
impl<'a> Running<'a> {
    fn new(
        proxies: &'a mut std::collections::BTreeMap<[u8; 16], ManagedProxy>,
        exposures: &'a mut std::collections::BTreeMap<[u8; 16], ManagedExposure>,
        retiring: &'a mut RetiringProxies,
        host_io: bool,
        guest: Option<&'a super::guest::member::Member>,
    ) -> Self {
        Self {
            proxies,
            exposures,
            retiring,
            host_io,
            guest,
        }
    }

    /// 把一个本机代理加入运行表：容量、重复项、监听冲突、plan、监听能力和授权失败退役全部
    /// 沿用原有 legacy `proxy` 路径。监听地址与 backend 只由 `service_proxy_plan` 派生，
    /// 请求自报的地址族之外没有可选输入。
    pub(super) fn bind_proxy(
        &mut self,
        node: &mut Node,
        service: [u8; 16],
        family6: bool,
        wall: u64,
        now: u64,
    ) -> Result<SocketAddr> {
        if !self.host_io {
            return Err(Error::Invalid("PROXY_REQUIRES_HOST_MODE"));
        }
        if self.proxies.len() >= 16 || self.retiring.full() {
            return Err(Error::Invalid("SERVICE_PROXY_CAPACITY"));
        }
        if self.proxies.contains_key(&service) {
            return Err(Error::Invalid("SERVICE_PROXY_RESOURCE_OR_DUPLICATE"));
        }
        let plan = node.service_proxy_plan(service, family6, wall, now)?;
        if self
            .proxies
            .values()
            .any(|managed| managed.plan.listen == plan.listen)
        {
            return Err(Error::Invalid("VIP_CONFLICT"));
        }
        let listen = plan.listen;
        let proxy =
            super::tcp::Proxy::start(TcpListener::bind(listen)?, super::tcp::Limits::default())?;
        if !plan.backends.is_empty()
            && let Err(error) = proxy.authorize(
                plan.backends.clone(),
                Instant::now() + Duration::from_secs(2),
            )
        {
            self.retiring.retire(proxy);
            return Err(error.into());
        }
        self.proxies.insert(
            service,
            ManagedProxy {
                family6,
                proxy,
                plan,
            },
        );
        Ok(listen)
    }

    /// 把一项移出代理运行表并交给既有退役队列；已经在表外时返回 `false`，不做任何事。
    pub(super) fn stop_proxy(&mut self, service: [u8; 16]) -> bool {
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
    pub(super) fn bind_exposure(
        &mut self,
        node: &mut Node,
        id: [u8; 16],
        scope: Option<[u8; 16]>,
        wall: u64,
        now: u64,
    ) -> Result<SocketAddr> {
        if !self.host_io {
            return Err(Error::Invalid("EXPOSURE_REQUIRES_HOST_MODE"));
        }
        if self.exposures.len() >= 16 || self.retiring.full() || self.exposures.contains_key(&id) {
            return Err(Error::Invalid("EXPOSURE_RESOURCE_OR_DUPLICATE"));
        }
        let plan = node.exposure_plan(id, wall, now)?;
        if scope.is_some_and(|scope| scope != plan.lease.service) {
            return Err(Error::Invalid("EXPOSURE_VERSION_CHANGED"));
        }
        if self
            .exposures
            .values()
            .any(|exposure| exposure.plan.lease.listen == plan.lease.listen)
        {
            return Err(Error::Invalid("EXPOSURE_LISTEN_CONFLICT"));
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
    pub(super) fn stop_exposure(&mut self, id: [u8; 16]) {
        retire_exposure(&mut *self.exposures, &mut *self.retiring, id);
    }

    /// 该服务资源当前本机已配置的转发绑定；没有访客入口时为空。
    pub(super) fn guest_bindings(&self, resource: &[u8; 16]) -> Vec<([u8; 32], usize)> {
        self.guest
            .map_or_else(Vec::new, |guest| guest.resource_bindings(resource))
    }

    pub(super) fn proxy(&self, service: &[u8; 16]) -> Option<Value> {
        let managed = self.proxies.get(service)?;
        let stats = managed.proxy.stats();
        Some(json!({
            "service":hex(service),
            "running":true,
            "listen":managed.plan.listen,
            "active":stats.active,
            "accepted":stats.accepted,
            "rejected":stats.rejected,
            "bytes":stats.bytes,
            "selections":stats.backend_selections,
            "healthy":stats.healthy_backends,
            "backends":stats.backends.iter().map(|backend| json!({
                "addr":backend.addr,
                "healthy":backend.healthy,
                "selected":backend.selected,
            })).collect::<Vec<_>>(),
        }))
    }
    /// 该 Exposure 当前的运行项；未运行时为 `None`。
    pub(super) fn exposure(&self, id: &[u8; 16]) -> Option<Value> {
        let entry = self.exposures.get(id)?;
        let stats = entry.proxy.stats();
        Some(json!({
            "exposure":hex(id),
            "service":hex(&entry.plan.lease.service),
            "running":true,
            "listening":true,
            "listen":entry.plan.lease.listen,
            "active":stats.active,
            "accepted":stats.accepted,
            "rejected":stats.rejected,
            "bytes":stats.bytes,
            "selections":stats.backend_selections,
        }))
    }
    /// 运行项租约声明的服务资源；未运行时为 `None`。
    pub(super) fn exposure_service(&self, id: &[u8; 16]) -> Option<[u8; 16]> {
        self.exposures.get(id).map(|entry| entry.plan.lease.service)
    }
}
fn exposure_deadline(plan: &super::exposure::Plan, now: u64) -> Result<Instant> {
    let expiry = UNIX_EPOCH
        .checked_add(Duration::from_secs(plan.expires))
        .ok_or_else(bad)?;
    let left = expiry
        .duration_since(SystemTime::now())
        .map_err(|_| Error::Invalid("EXPOSURE_EXPIRED"))?;
    Ok(Instant::now()
        + left
            .min(Duration::from_millis(500))
            .min(Duration::from_millis(plan.deadline.saturating_sub(now))))
}
fn maintain_exposures(
    node: &mut Node,
    entries: &mut std::collections::BTreeMap<[u8; 16], ManagedExposure>,
    wall: u64,
    now: u64,
    retired: &mut RetiringProxies,
) {
    let old = std::mem::take(entries);
    for (id, mut entry) in old {
        let valid = (|| -> Result<()> {
            let plan = node.exposure_plan(id, wall, now)?;
            if plan.object != entry.plan.object || plan.lease != entry.plan.lease {
                return Err(Error::Invalid("EXPOSURE_VERSION_CHANGED"));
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
            Err(Error::Invalid("SERVICE_COMMIT_BUSY")) => {
                entry.proxy.pause();
                entries.insert(id, entry);
            }
            Err(_) => {
                retired.retire(entry.proxy);
            }
        }
    }
}

fn pause_proxies(
    proxies: &std::collections::BTreeMap<[u8; 16], ManagedProxy>,
    exposures: &std::collections::BTreeMap<[u8; 16], ManagedExposure>,
) {
    for proxy in proxies.values() {
        proxy.proxy.pause();
    }
    for exposure in exposures.values() {
        exposure.proxy.pause();
    }
}

/// What one DNS publication carries: at most one confirmed IPv4 and one confirmed IPv6 per
/// node. The choice within each family is the minimum address, the same selection
/// `ManagementView::address_for` makes for the data path.
type DnsMember = (NodeId, Option<Ipv4Addr>, Option<Ipv6Addr>);

/// The confirmed member set for the member-only zone. `address_view` is one coherent owner
/// snapshot: readiness, availability and every entry's ownership were already checked, so a
/// pending, unavailable or conflict-affected view is `None` and publishes no member names. One
/// traversal then keeps the minimum address per node and family; there is no per-node rescan.
fn dns_members(node: &Node) -> Vec<DnsMember> {
    let Some(view) = node.address_view() else {
        return Vec::new();
    };
    let mut members: std::collections::BTreeMap<NodeId, (Option<Ipv4Addr>, Option<Ipv6Addr>)> =
        std::collections::BTreeMap::new();
    for entry in view.entries {
        let slot = members.entry(entry.node).or_default();
        match entry.address {
            IpAddr::V4(address) => {
                slot.0 = Some(slot.0.map_or(address, |current| current.min(address)))
            }
            IpAddr::V6(address) => {
                slot.1 = Some(slot.1.map_or(address, |current| current.min(address)))
            }
        }
    }
    members
        .into_iter()
        .filter(|(_, (ipv4, ipv6))| ipv4.is_some() || ipv6.is_some())
        .map(|(id, (ipv4, ipv6))| (id, ipv4, ipv6))
        .collect()
}

/// Republish only when the confirmed member set changed. This runs in the member loop right
/// after the management view is published and again before the loop waits, so the responder
/// never keeps a view the node has already withdrawn; the bounded refresh interval is not the
/// revocation path.
fn publish_dns(node: &Node, server: &super::dns::DnsServer, published: &mut Vec<DnsMember>) {
    let members = dns_members(node);
    if members == *published {
        return;
    }
    server.update_zone(super::dns::member_zone(
        super::dns::DEFAULT_DOMAIN,
        super::dns::DEFAULT_TTL,
        members.iter().copied(),
    ));
    *published = members;
}

fn exposure_proxy(node: &Node, plan: &super::exposure::Plan) -> Result<super::tcp::Proxy> {
    let limits = super::tcp::Limits {
        max_connections: usize::from(plan.lease.connection_limit),
        bytes_per_second: u64::from(plan.lease.rate),
        sources: plan.lease.sources.clone(),
        ..super::tcp::Limits::default()
    };
    if let Some(permit) = &node.native_io.native {
        if permit.network_id() != node.trust.network || permit.local_node_id() != node.id() {
            return Err(Error::Invalid("EXPOSURE_NATIVE_CONTEXT_MISMATCH"));
        }
        let listener =
            crate::native::tcp::GuardedListener::bind(permit.clone(), plan.lease.listen)?;
        return Ok(super::tcp::Proxy::start_native_host(listener, limits)?);
    }
    if !plan.lease.listen.ip().is_loopback() {
        return Err(Error::Invalid(
            "SERVICE_EXPOSURE_REAL_NETWORK_PERMIT_REQUIRED",
        ));
    }
    let listener = TcpListener::bind(plan.lease.listen)?;
    Ok(super::tcp::Proxy::start(listener, limits)?)
}

/// 把一项移出运行表并交给既有退役队列；已经在表外时不做任何事。
fn retire_exposure(
    exposures: &mut std::collections::BTreeMap<[u8; 16], ManagedExposure>,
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

/// Lowercase transport name for the status view, matching `path_metrics_transport_order`.
pub(super) fn transport_name(kind: bee_core::transport::TransportKind) -> &'static str {
    use bee_core::transport::TransportKind;
    match kind {
        TransportKind::Udp4 => "udp4",
        TransportKind::Udp6 => "udp6",
        TransportKind::Tcp4 => "tcp4",
        TransportKind::Tcp6 => "tcp6",
    }
}

/// Read-only connectivity facts for the local status command. Every value is read from state that
/// already exists: no packet, Trust, Path, Hop epoch or metric is created by asking.
/// Read-only view of the signed topology the controller plans from. Nothing is dialed or created.
pub(super) fn topology_view(node: &Node, wall: u64, now: u64) -> Result<Value> {
    let Some(enrollment) = node.enrollment.as_ref() else {
        return Ok(json!({"enabled": false}));
    };
    let graph = enrollment
        .autonomy
        .topology
        .snapshot(&enrollment.members, wall, now);
    let autonomy = node.autonomy_resources().map(|r| {
        json!({
            "dials": r.dials,
            "hints": r.hints,
            "candidate_peers": r.candidate_peers,
            "node_slots": r.node_slots,
            "link_slots": r.link_slots,
            "bootstrap_seeds": r.bootstrap_seeds,
            "accepted": r.accepted,
            "sent": r.sent,
        })
    });
    let node_event = |event: &crate::autonomy::NodeGossipEvent| {
        json!({
            "message_id": event.message_id.map(|id| hex(&id)),
            "origin": hex(&event.origin),
            "neighbor": hex(&event.neighbor),
            "sequence": event.sequence,
            "at_ms": event.at_ms,
            "stage": event.stage,
            "error": event.error,
        })
    };
    let local_sequence = node.current_local_publication(now);
    Ok(json!({
        "autonomy": autonomy,
        "recent_node_gossip": node.node_gossip_events().map(node_event).collect::<Vec<_>>(),
        "local_node_gossip": {
            "sequence": local_sequence,
            "pending": local_sequence.into_iter().flat_map(|_| node.local_node_gossip_pending())
                .map(|peer| hex(peer)).collect::<Vec<_>>(),
            "peers": node.local_node_gossip_events(local_sequence).map(node_event).collect::<Vec<_>>(),
        },
        "nodes": graph.nodes.iter().map(|(id, view)| json!({
            "node": hex(id),
            "relay": view.relay,
        })).collect::<Vec<_>>(),
        "links": graph.links.iter().map(|link| json!({
            "a": hex(&link.a),
            "b": hex(&link.b),
            // The signed adjacency's own transport; lowercase keeps the status view stable.
            "transport": transport_name(link.transport),
        })).collect::<Vec<_>>(),
        "routes": node.path_runtime.routes.iter().map(|(peer, next)| json!({
            "peer": hex(peer),
            "next": hex(next),
        })).collect::<Vec<_>>(),
        "routing": routing_view(node),
    }))
}

/// 路由广告的只读观察：候选、选择、冲突、期限与物化状态；未启用时为 `null`。
pub(super) fn routing_view(node: &Node) -> Value {
    let Some(view) = node.routing_observation() else {
        return Value::Null;
    };
    let advertisement = |ad: &bee_core::routing::RouteAdvertisement| {
        json!({
            "prefix": format!("{}/{}", ad.prefix.addr(), ad.prefix.prefix_len()),
            "group": ad.group.as_str(),
            "advertiser": hex(&ad.advertiser),
            "mode": if ad.mode == bee_core::routing::AdvertiseMode::Exclusive {
                "exclusive"
            } else {
                "failover"
            },
            "metric": ad.metric,
            "masquerade": ad.masquerade,
            "sequence": ad.sequence,
        })
    };
    json!({
        "version": view.version,
        "materialized": view.materialized,
        "now_ms": view.now_ms,
        "exit_node": view.exit_node.map(|node| hex(&node)),
        "exit_allow_lan": view.exit_allow_lan,
        "blocked_prefixes": view.blocked_prefixes.iter()
            .map(|prefix| format!("{}/{}", prefix.addr(), prefix.prefix_len()))
            .collect::<Vec<_>>(),
        "candidates": view.candidates.iter().map(advertisement).collect::<Vec<_>>(),
        "routes": view.routes.iter().map(|route| {
            let mut value = advertisement(&route.advertisement);
            value["status"] = json!(match route.status {
                bee_core::routing::RouteStatus::Active => "active",
                bee_core::routing::RouteStatus::ConflictSuppressed => "conflict_suppressed",
            });
            value["standbys"] = json!(route.standbys.iter().map(|peer| hex(peer)).collect::<Vec<_>>());
            value
        }).collect::<Vec<_>>(),
        "conflicts": view.conflicts.iter().map(|conflict| json!({
            "prefix": format!("{}/{}", conflict.prefix.addr(), conflict.prefix.prefix_len()),
            "groups": conflict.groups.iter().map(|group| group.as_str()).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "expiries": view.expiries.iter().map(|(ad, expires)| json!({
            "prefix": format!("{}/{}", ad.prefix.addr(), ad.prefix.prefix_len()),
            "group": ad.group.as_str(),
            "advertiser": hex(&ad.advertiser),
            "expires": expires,
        })).collect::<Vec<_>>(),
        "withdrawn": view.withdrawn,
        "refused": view.refused,
    })
}

pub(super) fn peer_status(node: &Node, now: u64) -> Vec<Value> {
    let mut peers: std::collections::BTreeSet<_> = node
        .trust
        .members
        .keys()
        .copied()
        .filter(|peer| *peer != node.id())
        .collect();
    peers.extend(
        node.mesh_path_views(now)
            .into_iter()
            .take(64)
            .map(|path| path.peer),
    );
    peers
        .into_iter()
        .map(|peer| json!({"node": hex(&peer), "name": node.peer_names.get(&peer)}))
        .collect()
}

fn diagnostics(node: &Node, now: u64) -> Result<Value> {
    let neighbors = node
        .transports
        .neighbors
        .iter()
        .map(|(peer, neighbor)| {
            let configured = neighbor.configured.iter().map(SocketAddr::to_string);
            json!({
                "peer": hex(peer),
                "configured": configured.collect::<Vec<_>>(),
                "live_endpoints": neighbor.live_endpoints(now),
                "probes": neighbor.probes.iter().map(|(endpoint, metrics)| json!({
                    "address": endpoint.address,
                    "socket": endpoint.socket,
                    "transport": if endpoint.tcp { "tcp" } else { "udp" },
                    "metrics": metrics,
                })).collect::<Vec<_>>(),
                "pmtu": neighbor.validated.iter().filter_map(|(&(socket, address), &until)| {
                    if until <= now { return None; }
                    let endpoint = crate::Endpoint { socket, address, tcp: false };
                    let key = node.udp_pmtu_key(*peer, endpoint, now)?;
                    let platform = node.transports.pmtu_platform_ready(socket);
                    let capability = node.pmtu_capability(key);
                    let state = node.transports.pmtud.get(&(*peer, endpoint))
                        .filter(|state| state.key == key);
                    let confirmed = state.and_then(|state| state.usable_confirmation(now));
                    Some(json!({
                        "direction": "tx",
                        "family": if address.is_ipv6() { "ipv6" } else { "ipv4" },
                        "socket": socket,
                        "address": address,
                        "state": if !platform { "disabled/platform" }
                            else if capability.is_none() { "disabled/capability" }
                            else { state.map_or("base", |state| state.phase.name()) },
                        "confirmed_frame_bytes": confirmed.map(|(size, _)| size),
                        "observed_cap_bytes": node.observed_udp_limit(*peer, endpoint, now),
                        "probe_size_bytes": state.and_then(|state| state.pending.map(|flight| flight.size)),
                        "probe_count": state.map_or(0, |state| state.failures),
                        "last_event": state.map(|state| state.last_event),
                        "valid_for_ms": confirmed.map(|(_, expires)| expires.saturating_sub(now)),
                    }))
                }).collect::<Vec<_>>(),
                "hop_epoch_installed": node.neighbor_epoch(*peer).is_some(),
                "live_validated_tuples": neighbor
                    .validated
                    .values()
                    .filter(|until| **until > now)
                    .count(),
            })
        })
        .collect::<Vec<_>>();
    let resources = node.resources();
    // Active paths per remote member, so a relayed pair is visible as reachable rather than
    // being mistaken for "no neighbor" just because the hop is not a direct neighbor.
    let reachable = node
        .trust
        .members
        .keys()
        .filter(|peer| **peer != node.id())
        .map(|peer| {
            json!({
                "peer": hex(peer),
                "active_paths": node.mesh_paths(*peer, now).len(),
            })
        })
        .collect::<Vec<_>>();
    Ok(json!({
        "bind": node.addresses()?,
        "bootstrap_observations": node.bootstrap_observations(now).into_iter().map(|fact| json!({
            "bootstrap": hex(&fact.bootstrap),
            "socket": fact.socket,
            "local": fact.local_addr,
            "server": fact.server,
            "external": fact.external_addr,
            "observed_at": fact.observed_at,
            "expires_at": fact.expires_at,
        })).collect::<Vec<_>>(),
        "tcp_carriers": node.transports.tcp.len(),
        "reachable": reachable,
        "neighbors": neighbors,
        "resources": resources.status(),
    }))
}

#[cfg(feature = "connectivity-dht")]
fn dht_seeds_refresh_command(node: &mut Node, value: &Value) -> Result<Value> {
    keys(value, &["op"])?;
    let count = node.refresh_discovery_seeds()?;
    Ok(json!({"event":"dht_seeds_refreshed","seeds_count":count}))
}

/// Local STUN management only: one explicit request on an already-bound socket, or a read of the
/// existing observation table. That table is a local fact, never a Neighbor, Path or Hint.
fn stun_command(node: &mut Node, v: &Value, now: u64) -> Result<Value> {
    match text(v, "op")? {
        "stun_status" => {
            keys(v, &["op"])?;
            let observations = node
                .stun_observations(now)
                .into_iter()
                .map(|o| {
                    json!({
                        "socket": o.socket,
                        "local_addr": o.local_addr,
                        "server": o.server,
                        "external_addr": o.external_addr,
                        "observed_at": o.observed_at,
                        "expires_at": o.expires_at,
                    })
                })
                .collect::<Vec<_>>();
            Ok(json!({"event":"stun_status","observations":observations}))
        }
        "stun" => {
            keys(v, &["op", "socket", "server"])?;
            let socket = usize::try_from(number(v, "socket")?).map_err(|_| bad())?;
            // A literal address only: no name resolution and no automatic or repeated probe.
            let server = text(v, "server")?
                .parse::<SocketAddr>()
                .map_err(|_| bad())?;
            // Scope, permit, family, slot, rate and transaction checks all stay in begin_stun.
            node.begin_stun(socket, server, now)?;
            // The transaction id never leaves the Node, and nothing is marked as authenticated.
            Ok(json!({"event":"stun_started","socket":socket,"server":server}))
        }
        _ => Err(Error::Invalid("SERVICE_COMMAND_NOT_ALLOWED")),
    }
}

/// Native data-plane readiness. The lab controller already owns target intents, BFS control
/// routes (including relayed hops), the session handshake, the planner and path installation, so
/// the native loop drives it instead of rebuilding a worse subset of it.
const ESTABLISH_RETRY_MS: u64 = 2000;
const ESTABLISH_PEERS: usize = 8;

#[derive(Default)]
struct EstablishState {
    /// Next time a not-yet-reachable member is registered as an intent, per peer.
    retry: std::collections::BTreeMap<NodeId, u64>,
}

fn establish(node: &mut Node, wall: u64, now: u64, state: &mut EstablishState) -> Vec<Value> {
    state.retry.retain(|peer, _| {
        node.trust
            .members
            .get(peer)
            .is_some_and(|member| member.data)
    });
    // Every permitted DATA member is an intent; the controller decides direct or relayed hops
    // from the signed topology it has actually observed.
    // Skip already-registered peers BEFORE applying the cap: taking the first N and then
    // filtering would starve every member beyond the cap forever.
    let candidates: Vec<NodeId> = node
        .trust
        .members
        .iter()
        .filter(|(peer, member)| **peer != node.id() && member.data)
        .map(|(peer, _)| *peer)
        .filter(|peer| !node.mesh_target_registered(*peer))
        .take(ESTABLISH_PEERS)
        .collect();
    let mut events = Vec::new();
    for peer in candidates {
        if now < state.retry.get(&peer).copied().unwrap_or(0) {
            continue;
        }
        state
            .retry
            .insert(peer, now.saturating_add(ESTABLISH_RETRY_MS));
        events.push(match node.connect_mesh(peer) {
            Ok(()) => json!({"event":"target_registered","peer":hex(&peer)}),
            Err(error) => {
                json!({"event":"target_error","peer":hex(&peer),"detail":error.to_string()})
            }
        });
    }
    if let Err(error) = node.controller_tick(wall, now) {
        events.push(json!({"event":"controller_error","detail":error.to_string()}));
    }
    events
}

fn bound_device(
    socket: Option<&std::net::UdpSocket>,
    kind: bee_core::transport::TransportKind,
    local: SocketAddr,
) -> Option<String> {
    if local.ip().is_unspecified()
        || !matches!(
            kind,
            bee_core::transport::TransportKind::Udp4 | bee_core::transport::TransportKind::Udp6
        )
    {
        return None;
    }
    crate::native::bound_udp_device(socket?)
}

fn udp_sockets(node: &Node) -> Vec<Value> {
    use std::os::fd::AsFd;
    node.transports.sockets.iter().enumerate().map(|(index, socket)| {
        json!({
            "socket": index,
            "local": socket.local_addr().ok(),
            "cookie": crate::native::socket_cookie(socket.as_fd()).ok().map(|id| id.to_string()),
            "receive": crate::native::udp_receive(socket),
        })
    }).collect()
}

fn scheduler_status(node: &Node, now: u64) -> Value {
    let paths = node.mesh_path_views(now);
    let flows = node.mesh_flow_bindings();
    let (generation, state, blocked, fallback_count, bind_stale) = node.policy_status();
    json!({
        "mode":node.path_mode().map(|mode|mode.as_str()),
        "policy_generation":generation,"policy_state":state,
        "blocked_peers":blocked.iter().map(|peer|hex(peer)).collect::<Vec<_>>(),
        "fallback_count":fallback_count,"bind_stale":bind_stale,
        "aggregate":node.aggregate_config().map(|config|json!({
            "flow":{"source":config.flow.source,"destination":config.flow.destination,
                "source_port":config.flow.source_port,"destination_port":config.flow.destination_port,"protocol":config.flow.protocol},
            "capacity_bps":config.capacity_bps,"latency_us":config.latency_us,
            "latency_source":"application_probe_half_rtt_or_configured_one_way_model",
        })),
        "aggregate_queue":node.aggregate_queue(now).into_iter().map(|(path,wait)|json!({"path":hex(&path),"estimated_wait_us":wait})).collect::<Vec<_>>(),
        "paths_total":paths.len(),"path_report_limit":64,
        "flows_total":flows.len(),"flow_report_limit":128,
        "paths":paths.iter().take(64).map(|view| {
            let (origin, route, family, fallback) = node.path_policy_status(view, now);
            json!({
            "path":hex(&view.path),"peer":hex(&view.peer),"epoch":hex(&view.epoch),
            "next_hop":hex(&view.next_hop),"kind":format!("{:?}",view.kind),
            "label":view.label,"generation":view.generation,"socket":view.socket,
            "local":view.local_addr,"remote":view.remote_addr,"expires_at_ms":view.expires_at,
            "dev":bound_device(node.transports.sockets.get(view.socket).map(|socket| &**socket), view.kind, view.local_addr),
            "rule_origin":origin,"route_constraint":route,"family_constraint":family,
            "outer_family":if view.remote_addr.is_ipv6() { "ipv6" } else { "ipv4" },
            "fallback_reason":fallback,
        })}).collect::<Vec<_>>(),
        "flows":flows.iter().take(128).map(|(flow,path)|json!({
            "source":flow.source,"destination":flow.destination,"source_port":flow.source_port,
            "destination_port":flow.destination_port,"protocol":flow.protocol,"path":hex(path),
        })).collect::<Vec<_>>(),
    })
}

/// Linux 成员默认接入宿主 TUN，也可只运行用户态成员。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Host,
    Userspace,
}

/// 在当前 network namespace 前台运行成员，直到收到控制停止或信号。
pub fn run(config_path: &Path, permit_path: Option<&Path>, mode: Mode) -> Result<()> {
    crate::runtime::handle().block_on(async {
        let signals = Signals::new()?;
        let result = serve(config_path, permit_path, signals, mode).await;
        let _ = super::output::flush().await;
        result
    })
}

/// 服务状态的首次启动标记，与状态放在同一目录。
///
/// `Ok(Some((dev, ino)))` 表示这份状态还没初始化过，本次允许初始化且标记由本次建立，返回值
/// 是那个标记的设备号与 inode；`Ok(None)` 表示同一份状态已经初始化过，恢复入口只能沿用既有
/// 文件。整份状态被删除时标记一并消失，才回到允许初始化的状态；只要标记还在，就绝不补建缺失
/// 状态。标记以 `create_new` 建立，符号链接或已经存在的位置既不会跟随也不会被覆盖。`service`
/// 目录与直接调用它的 `Plane::open` 一样只在首次启动时以 0700 建立。
///
/// 返回创建者身份是为了让首次初始化失败时能撤掉自己刚建的标记，同时不会删掉并发者后来重建
/// 的同名文件。
pub(super) fn first_start_marker(directory: &Path) -> Result<Option<(u64, u64)>> {
    let service = directory.join("service");
    match fs::symlink_metadata(&service) {
        Ok(metadata) => {
            // SAFETY: geteuid 只读取本进程的有效用户 ID。
            if !metadata.is_dir()
                || metadata.file_type().is_symlink()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.permissions().mode() & 0o077 != 0
            {
                return Err(Error::Invalid("UNSAFE_SERVICE_DIRECTORY"));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new().mode(0o700).create(&service)?;
        }
        Err(error) => return Err(error.into()),
    }
    let marker = service.join(".first-start");
    match fs::symlink_metadata(&marker) {
        Ok(metadata) if metadata.is_file() => return Ok(None),
        // 目录、符号链接或设备都不能当作"已经初始化过"的证据。
        Ok(_) => return Err(Error::Invalid("UNSAFE_FIRST_START_MARKER")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&marker)
    {
        Ok(file) => file,
        // 并发的首次启动已经建立标记：本次按已初始化过处理。
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    // 记住本次建立的那个文件的设备号与 inode；后面回滚只删同一个文件。
    let metadata = file.metadata()?;
    let created = (metadata.dev(), metadata.ino());
    file.write_all(b"bee service first start; delete only with the whole service state\n")?;
    file.sync_all()?;
    Ok(Some(created))
}

/// 恢复入口看到的首次启动判定：建立或验证标记失败一律回到原来的恢复拒绝，不另开入口。
fn first_start(directory: &Path) -> Result<Option<(u64, u64)>> {
    first_start_marker(directory).map_err(|_| Error::Invalid("MEMBER_RESTORE_REQUIRED"))
}

/// 首次初始化失败时撤掉本次自己建立的标记，下一次启动才能重新做首次初始化。
///
/// 只删除设备号与 inode 都和本次 `create_new` 结果相同的那个文件：并发者删除后重建的同名标记
/// 保持原样。比对不一致或删除失败都保留原错误，只在 stderr 多写一行原因，不吞掉失败本身。
/// 标记已经不存在说明没有东西被留下，不报告。已经落下部分状态时重跑会被 `Plane::open` 的开头
/// 检查拒绝，这是 fail-closed。
fn rollback_first_start(directory: &Path, marker: Option<(u64, u64)>, error: Error) -> Error {
    let Some(created) = marker else {
        return error;
    };
    let path = directory.join("service").join(".first-start");
    let kept = match fs::symlink_metadata(&path) {
        Ok(metadata) if (metadata.dev(), metadata.ino()) == created => {
            // 删除失败只报告，不换掉调用方真正关心的那个错误。
            fs::remove_file(&path).err().map(|error| error.to_string())
        }
        Ok(_) => Some("marker replaced by another first start".to_string()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => Some(error.to_string()),
    };
    if let Some(reason) = kept {
        eprintln!("SERVICE_FIRST_START_MARKER_KEPT: {reason}");
    }
    error
}

/// 持久状态初始化完成后保留标记，设备或运输故障不改变恢复语义。
fn abandon_first_start(
    directory: &Path,
    marker: Option<(u64, u64)>,
    initialized: bool,
    error: Error,
) -> Error {
    if initialized {
        error
    } else {
        rollback_first_start(directory, marker, error)
    }
}

fn open_initialized_service<T>(
    node: &mut Node,
    directory: &Path,
    initialize: bool,
    guest_bind: Option<SocketAddr>,
    initialized: &mut bool,
    open: impl FnOnce(&mut Node, Option<(SocketAddr, super::guest::budget::Ledger)>) -> Result<T>,
) -> Result<T> {
    let guest = guest_bind
        .map(|bind| {
            super::guest::budget::Ledger::open(
                &directory.join("service").join(super::GUEST_BUDGET),
                node.trust.network,
                node.id(),
                initialize,
            )
            .map(|budget| (bind, budget))
        })
        .transpose()?;
    // 必需的持久状态已建立，后续设备或监听失败时用原状态启动。
    *initialized = true;
    open(node, guest)
}

fn emit_startup(
    host: bool,
    node: &mut Node,
    prepare: impl FnOnce(&mut Node) -> Result<bool>,
    publish: impl FnOnce(&Node, &str) -> Result<()>,
) -> Result<bool> {
    let ready = if host { prepare(node)? } else { true };
    publish(node, if ready { "ready" } else { "started" })?;
    Ok(ready)
}

/// Submit one local command; no automatic replay after an uncertain result.
pub fn control(socket: &Path, command: &str) -> Result<Value> {
    crate::runtime::handle().block_on(super::control::client(socket, command))
}

/// 使用指定身份提交一条管理命令。
pub fn control_admin(
    socket: &Path,
    command: &str,
    identity: &bee_core::identity::Identity,
) -> Result<Value> {
    crate::runtime::handle().block_on(super::control::admin_client(socket, command, identity))
}

/// 恢复入口只检查服务目录、必需的 `service.sequence` 和 `service.state`。
/// 不打开或重命名文件、不加锁、不建目录，也不证明整套状态的新鲜度。
fn require_service_state(directory: &Path) -> Result<()> {
    super::check_state(&directory.join("service"), false)
}

async fn serve(
    config_path: &Path,
    permit_path: Option<&Path>,
    signals: Signals,
    mode: Mode,
) -> Result<()> {
    if matches!(mode, Mode::Host) {
        startup_stage("begin");
    }
    let mut cfg = member_config::Config::load(config_path, permit_path, mode)?;
    super::output::set_log_level(cfg.log_level);
    let dataplane = cfg
        .dataplane
        .map(|(role, preference)| preference.select(role, cfg.binds[0].is_ipv6()))
        .transpose()?;
    let host = match mode {
        Mode::Host => Some(super::host::load(cfg.host_config.as_deref())?),
        Mode::Userspace => None,
    };
    let mut runtime_directory = super::control::prepare_runtime_directory(&cfg.control_socket)?;
    let mut inputs = super::control::Server::bind_pair(
        &cfg.control_socket,
        cfg.admin_socket.as_deref().zip(cfg.admin_access),
    )?;
    if let Some(directory) = &mut runtime_directory {
        directory.mark_bound();
    }
    let directory = cfg.directory.clone();
    let marker = if cfg.initialize {
        first_start(&directory)?
    } else {
        None
    };
    if cfg.initialize && marker.is_none() {
        cfg.initialize = false;
        cfg.management.initialize = false;
        cfg.enrollment.management.initialize = false;
        if let Some((_, initialize)) = &mut cfg.authority {
            *initialize = false;
        }
    }
    let mut initialized = false;
    let mut stop_reply = None;
    let result = serve_config(
        cfg,
        dataplane,
        signals,
        &mut inputs,
        &mut stop_reply,
        host,
        &mut initialized,
    )
    .await
    .map_err(|error| abandon_first_start(&directory, marker, initialized, error));
    let result = result.and(inputs.quiesce().await);
    if let Some((reply, typed)) = stop_reply {
        let value = match (typed, &result) {
            (Some((id, Some((mut journal, mut trail)), key)), Ok(())) => {
                let mut saved = json!({"v":1,"id":null,"result":{"state":"stopped"}});
                let outcome = saved.clone();
                let wall = wall().unwrap_or(0);
                let audit_enabled = trail.enabled();
                let persisted = tokio::task::spawn_blocking(move || {
                    // 审计终态先于 journal；审计不可确认时保留 intent，不释放 key。
                    let audited = trail.succeeded(wall);
                    match audited {
                        Ok(()) => (
                            true,
                            journal.run_write(|journal| journal.complete(&key, outcome)),
                        ),
                        Err(error) => (false, Err(error)),
                    }
                })
                .await;
                match persisted {
                    Ok((true, Ok(()))) => {
                        saved["id"] = id;
                        saved
                    }
                    Ok((false, _)) => {
                        // 固定文案，不含任何请求参数；安全停止已执行，审计缺口不伪装成成功。
                        eprintln!("MANAGEMENT_AUDIT_STOP_UNCONFIRMED");
                        super::mgmt_api::error(
                            id,
                            "RESULT_UNKNOWN",
                            "The request outcome could not be persisted",
                        )
                    }
                    _ => {
                        if audit_enabled {
                            eprintln!("MANAGEMENT_RESULT_UNKNOWN");
                        }
                        super::mgmt_api::error(
                            id,
                            "RESULT_UNKNOWN",
                            "The request outcome could not be persisted",
                        )
                    }
                }
            }
            (Some((id, Some((_, mut trail)), _)), Err(_)) => {
                let wall = wall().unwrap_or(0);
                let enabled = trail.enabled();
                let observed = if enabled {
                    match tokio::task::spawn_blocking(move || trail.unknown(wall)).await {
                        Ok(result) => result.map(|()| true),
                        Err(_) => Err(Error::Invalid("MANAGEMENT_AUDIT_UNAVAILABLE")),
                    }
                } else {
                    Ok(false)
                };
                super::mgmt_api::warn_observation(observed);
                super::mgmt_api::error(id, "RESULT_UNKNOWN", "Daemon shutdown outcome is unknown")
            }
            (Some((id, None, _)), _) => {
                eprintln!("MANAGEMENT_AUDIT_STOP_UNCONFIRMED");
                super::mgmt_api::error(id, "RESULT_UNKNOWN", "Daemon shutdown outcome is unknown")
            }
            (None, Ok(())) => json!({"event":"stopped"}),
            (None, Err(error)) => json!({"event":"command_error","reason":error.to_string()}),
        };
        let _ = reply.send(value);
    }
    let closed = inputs.close().await;
    result.and(closed)
}

type StopReply = Option<(
    tokio::sync::oneshot::Sender<Value>,
    Option<(
        Value,
        Option<(super::request_journal::Journal, super::mgmt_api::Trail)>,
        String,
    )>,
)>;

const GATEWAY_DNS_INTERVAL_MS: u64 = 30_000;

struct GatewayLookup {
    context: bee_core::PeerContextId,
    endpoint: (String, u16),
    next_lookup: u64,
    candidates_expire: Option<u64>,
    pending: Option<tokio::sync::oneshot::Receiver<Vec<SocketAddr>>>,
}

#[derive(Default)]
struct GatewayResolver {
    lookups: Vec<GatewayLookup>,
    next_poll: u64,
}

impl GatewayResolver {
    fn tick(&mut self, node: &mut Node, now: u64) {
        use std::net::ToSocketAddrs;
        use tokio::sync::oneshot::{self, error::TryRecvError};

        if self.lookups.is_empty() || now < self.next_poll {
            return;
        }
        self.next_poll = now.saturating_add(1000);
        let mut running = 0;
        for lookup in &mut self.lookups {
            if lookup.candidates_expire.is_some_and(|expiry| now >= expiry) {
                node.refresh_gateway_candidates(lookup.context, Vec::new(), now);
                lookup.candidates_expire = None;
            }
            let Some(rx) = &mut lookup.pending else {
                continue;
            };
            let addresses = match rx.try_recv() {
                Ok(addresses) if now < lookup.next_lookup => addresses,
                Ok(_) | Err(TryRecvError::Closed) => Vec::new(),
                Err(TryRecvError::Empty) => {
                    running += 1;
                    continue;
                }
            };
            lookup.pending = None;
            lookup.candidates_expire =
                (!addresses.is_empty()).then_some(now.saturating_add(2 * GATEWAY_DNS_INTERVAL_MS));
            node.refresh_gateway_candidates(lookup.context, addresses, now);
        }
        // 系统解析可能阻塞，未返回的查询始终占用名额，避免超时后不断创建线程。
        if running >= 2 {
            return;
        }
        let Some(lookup) = self
            .lookups
            .iter_mut()
            .filter(|entry| entry.pending.is_none() && entry.next_lookup <= now)
            .min_by_key(|entry| entry.next_lookup)
        else {
            return;
        };
        lookup.next_lookup = now.saturating_add(GATEWAY_DNS_INTERVAL_MS);
        let (host, port) = lookup.endpoint.clone();
        let (tx, rx) = oneshot::channel();
        lookup.pending = Some(rx);
        if let Err(error) = std::thread::Builder::new()
            .name("bee-gateway-dns".into())
            .spawn(move || {
                let addresses = (host.as_str(), port)
                    .to_socket_addrs()
                    .map(|results| results.take(64).collect())
                    .unwrap_or_default();
                let _ = tx.send(addresses);
            })
        {
            node.record_drop(error.into());
        }
    }
}

fn configure_member_peering(
    node: &mut Node,
    mappings: Vec<member_config::PeeringMapping>,
    resolver: &mut GatewayResolver,
    state_dir: &Path,
    start: Instant,
) -> Result<()> {
    if mappings.is_empty() {
        return Ok(());
    }
    let mut gateways = Vec::new();
    let mut routes = Vec::with_capacity(mappings.len());
    for mapping in mappings {
        if let Some(gateway) = mapping.gateway {
            if gateway.trust.remote() != mapping.remote
                || gateway.trust.context() != mapping.context
            {
                return Err(Error::Invalid("BAD_PEERING_CONFIGURATION"));
            }
            if let Some(endpoint) = mapping.dns_endpoint {
                resolver.lookups.push(GatewayLookup {
                    context: mapping.context,
                    endpoint,
                    next_lookup: 0,
                    candidates_expire: None,
                    pending: None,
                });
            }
            gateways.push(gateway);
        }
        if !mapping.alternatives.is_empty() {
            let mut candidates = vec![(mapping.local_gateway, mapping.context)];
            candidates.extend(mapping.alternatives);
            node.peering.gateway_groups.insert(
                mapping.context,
                crate::peering::GatewayGroup {
                    candidates,
                    selected: None,
                    recovering: None,
                },
            );
        }
        routes.push(crate::peering::PeeringRoute {
            context: mapping.context,
            local_gateway: mapping.local_gateway,
            export_prefixes: mapping.export_prefixes,
            import_prefixes: mapping.import_prefixes,
        });
    }
    if !gateways.is_empty() {
        let enrollment = node
            .enrollment
            .as_ref()
            .ok_or(Error::Invalid("PEERING_LOCAL_TICKET_DENIED"))?;
        let ticket = enrollment.own.clone();
        let roots = enrollment.roots.clone();
        node.configure_peering(
            gateways,
            ticket,
            &roots,
            state_dir,
            wall()?,
            start.elapsed().as_millis() as u64,
        )?;
    }
    node.configure_peering_routes(routes)
}

// 手签链路只接受同一委派、主体、Ticket 和地址租约的续期。自动签发链路不读此文件。
pub(crate) fn refresh_grant_file(
    node: &mut Node,
    context: bee_core::PeerContextId,
    file: &Path,
    wall: u64,
) -> Result<()> {
    use bee_core::peering::{MEMBER_GRANT_MAX_BYTES, MemberGrant};
    let Some(link) = node.peering.dynamic_links.get(&context.bytes()) else {
        return Ok(());
    };
    let current = &link.local_grant;
    if current.expires > wall.saturating_add(60) {
        return Ok(());
    }
    let grant = MemberGrant::decode(&crate::fs::read_protected(file, MEMBER_GRANT_MAX_BYTES)?)?;
    if grant == *current {
        return Ok(());
    }
    if grant.sequence <= current.sequence || grant.expires <= current.expires {
        return Err(Error::Invalid("PEERING_STALE_GRANT"));
    }
    let expected = MemberGrant {
        sequence: grant.sequence,
        not_before: grant.not_before,
        expires: grant.expires,
        signature: grant.signature,
        ..current.clone()
    };
    if grant != expected {
        return Err(Error::Invalid("PEERING_GRANT_UNTRUSTED"));
    }
    grant.verify_signature_at(wall)?;
    node.replace_local_peering_grant(context, grant)
}

// 同一成员可能用一个启动凭据配置多条链路。每次轮换只发布首张已验证的新版凭据。
fn publish_rotation_grant(
    path: &Path,
    previous: [u8; 32],
    grant: &bee_core::peering::MemberGrant,
) -> Result<()> {
    use bee_core::peering::{MEMBER_GRANT_MAX_BYTES, MemberGrant};
    let bytes = crate::fs::read_protected(path, MEMBER_GRANT_MAX_BYTES)?;
    let old = MemberGrant::decode(&bytes)?;
    if old.declaration == grant.declaration {
        return Ok(());
    }
    if old.declaration != previous
        || old.subject != grant.subject
        || old.issuer != grant.issuer
        || old.audience != grant.audience
    {
        return Err(Error::Invalid("PEERING_STALE_GRANT"));
    }
    if !super::reload::replace_file(path, &bytes, &grant.encode()?)? {
        return Err(Error::Invalid("PEERING_GRANT_SYNC_FAILED"));
    }
    Ok(())
}

pub(crate) fn peering_status(node: &Node, wall: u64, now: u64) -> Value {
    let mappings = node
        .peering_mappings()
        .map(|route| {
            let status = node.peering_link_status(route.context, wall, now);
            let mut mapping = json!({
                "context": hex(&route.context.bytes()),
                "local_gateway": hex(&route.local_gateway),
                "role": status.role,
                "handshake": status.handshake,
                "last_rejection": status.last_rejection,
                "traffic": status.traffic,
            });
            if let Some(control) = status.control {
                mapping["control"] = json!(control);
            }
            if status.handshake == "established" {
                mapping["pmtu"] = json!(node.peering_mtu_status(route.context, now));
            }
            if let Some(group) = node.peering.gateway_groups.get(&route.context) {
                mapping["selected_gateway"] =
                    json!(group.selected.map(|(gateway, _)| hex(&gateway)));
                mapping["selected_context"] =
                    json!(group.selected.map(|(_, context)| hex(&context.bytes())));
                mapping["recovering_gateway"] = json!(
                    group
                        .recovering
                        .as_ref()
                        .map(|pending| hex(&pending.gateway))
                );
                mapping["gateway_candidates"] =
                    json!(group.candidates.iter().map(|(gateway, context)| json!({
                    "gateway": hex(gateway), "context": hex(&context.bytes()),
                    "advertised": node.gateway_advertised(*gateway, *context, wall, now),
                    "path_ready": node.mesh_path_ready(*gateway, now),
                })).collect::<Vec<_>>());
            }
            if let Some(link) = node.peering.dynamic_links.get(&route.context.bytes()) {
                mapping["declaration"] = link.rotation_status(wall, now);
                if let Some(transit) = link.transit_status(wall) {
                    mapping["transit"] = transit;
                }
            }
            mapping
        })
        .collect::<Vec<_>>();
    json!({"configured": !mappings.is_empty(), "mappings": mappings})
}

fn host_tun_mtu(raw: Option<usize>, ipv6: bool) -> usize {
    let mtu = raw.unwrap_or(bee_core::packetizer::DEFAULT_INNER_MTU);
    if ipv6 {
        mtu.max(bee_core::packetizer::DEFAULT_INNER_MTU)
    } else {
        mtu
    }
}

async fn serve_config(
    cfg: member_config::Config,
    dataplane: Option<crate::dco::Selection>,
    mut signals: Signals,
    inputs: &mut super::control::Server,
    stop_reply: &mut StopReply,
    host: Option<super::host::policy::Config>,
    initialized: &mut bool,
) -> Result<()> {
    let host_mode = host.is_some();
    let journal_enabled = cfg.admin_access.is_some();
    let member_config::Config {
        source,
        packet_acl,
        identity,
        alias,
        peers,
        auto_claim,
        enrollment,
        mut binds,
        automatic_binds,
        literal_binds,
        family_preference,
        interfaces,
        bind_interfaces,
        access,
        adoption,
        limits: declared_limits,
        directory,
        initialize,
        initial,
        tcp: tcp_config,
        mut connectivity,
        statistics_mode,
        statistics_endpoint,
        path_mode,
        path_policy,
        governance,
        aggregate,
        exposure_enabled,
        authority,
        admin_audit,
        admin_audit_rotate_segments,
        admin_audit_dir,
        management,
        routing,
        peering,
        peering_dynamic,
        peering_grants,
        signer,
        bootstraps,
        guest_bind,
        dns: dns_bind,
        ..
    } = cfg;
    let host_ipv6 = host.as_ref().is_some_and(|policy| {
        policy
            .supports_ipv6(routing.is_some() || !peering.is_empty() || !peering_dynamic.is_empty())
    });
    // Service 成对文件与成员状态一起必需：恢复时在成员日志与 floor 都已校验、但尚未重写或
    // 预留序号时先拒绝，避免“先预留成员序号、再发现 Service 状态缺失”。
    let startup = crate::enrollment::Startup {
        initialize,
        check: (!initialize).then_some(require_service_state as fn(&Path) -> Result<()>),
    };
    let mut node = Node::bind_member_policy(
        identity,
        enrollment,
        &binds,
        declared_limits,
        (initial, 0),
        crate::enrollment::Access {
            policy: access,
            adoption,
        },
        startup,
    )?;
    node.set_initial_path_policy(path_policy.unwrap_or_default(), governance)?;
    node.path_runtime.family_preferences = bind_interfaces
        .iter()
        .map(|name| {
            name.as_ref()
                .and_then(|name| interfaces.get(name))
                .copied()
                .unwrap_or(family_preference)
        })
        .collect();
    node.alias = alias;
    node.peer_names = peers;
    node.set_local_packet_acl(packet_acl.iter().map(Into::into).collect());
    // 路由广告只在显式声明时启用。只有会接收广告（从而记录版本下限）的声明才需要
    // 持久化文件，纯发布方缺省时不创建任何状态。
    if let Some(routing) = routing {
        let receives = routing.accept.accept_subnets
            || routing.accept.exit_node.is_some()
            || !routing.grants.is_empty();
        let store = receives
            .then(|| crate::routing::Store::open(directory.join("routing.floors")))
            .transpose()?;
        node.enable_routing(routing, store, 0)?;
    }
    let mut rpc = super::mgmt_api::Dispatcher::new(
        Some(super::reload::Reload::new(source, bind_interfaces.clone())?),
        exposure_enabled,
        statistics_mode,
        directory.clone(),
    )?;
    if journal_enabled {
        rpc.install_journal(super::request_journal::Journal::open(
            &directory,
            node.trust.network,
            node.id(),
        )?);
    }
    if let Some((signer, initialize)) = authority {
        rpc.install_authority(super::admin_artifacts::Authority::open(
            &directory,
            node.trust.network,
            signer,
            initialize,
        )?);
    }
    if admin_audit {
        // 未声明位置时使用 Linux 默认的审计目录，显式 admin_audit_dir 覆盖它。
        // 直属父目录由打开审计时的既有检查校验：open 要求它已存在、由服务 UID 拥有
        // 且无组/其他权限，这里既不建父链也不改权限。
        let (parent, name) = match admin_audit_dir {
            Some((parent, name)) => (parent, name),
            None => (
                std::path::PathBuf::from("/var/log/bee"),
                std::ffi::OsString::from("management-audit"),
            ),
        };
        let network = node.trust.network;
        let owner = node.id();
        let audit = tokio::task::spawn_blocking(move || {
            super::audit::Audit::open(&parent, &name, network, owner, admin_audit_rotate_segments)
        })
        .await
        .map_err(|_| Error::Invalid("MANAGEMENT_AUDIT_UNAVAILABLE"))??;
        rpc.install_audit(audit);
    }
    if host_mode {
        node.enable_host_guard();
        if let Some(config) = &tcp_config {
            node.set_host_endpoints(config.host_endpoints())?;
        }
    }
    let host_start = Instant::now();
    let mut service_closed = false;
    let mut connectivity_closed = false;
    let mut dns: Option<super::dns::DnsServer> = None;
    let mut stopped_event = None;
    let outcome: Result<()> = async {
    node.set_statistics_enabled(statistics_mode != "off");
    #[cfg(feature = "otel")]
    let _exporter = statistics_endpoint.as_deref()
        .map(|endpoint| {
            crate::telemetry::otel::Exporter::start(node.statistics_registry(), endpoint)
        })
        .transpose()?;
    #[cfg(not(feature = "otel"))]
    let _ = statistics_endpoint;
    if node.management_state().is_none() {
        node.enable_management(management, None, initial, 0)?;
    }
    if let Some(policy) = auto_claim {
        node.set_auto_claim_policy(policy)?;
    }
    if let Some(signer) = signer {
        node.attach_management_signer(signer)?;
    }
    let mut issuer_files = Vec::new();
    if let Some(spec) = peering_grants {
        node.enable_peering_grants(spec.signer, spec.delegations, spec.initialize, initial)?;
        issuer_files = spec.files;
    }
    node.require_bridge_forwarding(host_mode && dataplane.is_none())?;
    if let Some(config) = aggregate {
        node.configure_aggregate(config)?;
    }
    node.set_path_mode(path_mode)?;
    let service_dir = directory.join("service");
    node.enable_service_plane(&service_dir, initialize, initial, 0)?;
    let mut last_host_mtu = None;
    let mut grant_files = Vec::new();
    let mut rotation_files = Vec::new();
    let mut gateway_resolver = GatewayResolver::default();
    let (mut bridge, mut guest) = open_initialized_service(&mut node, &directory, initialize, guest_bind, initialized, |node, guest| {
        for (ticket, endpoints) in bootstraps {
            node.add_bootstrap(ticket, endpoints, initial, 0)?;
        }
        if let Some(selection) = dataplane {
            match selection.mode {
                crate::dco::Mode::Relay => node.enable_member_relay(selection.relay_backend())?,
                crate::dco::Mode::Endpoint if selection.kernel() => node.set_endpoint_backend(true, initial, 0)?,
                crate::dco::Mode::Endpoint => {}
            }
            node.dataplane = Some(selection);
        }
        configure_member_peering(node, peering, &mut gateway_resolver, &service_dir, host_start)?;
        let mut links = Vec::with_capacity(peering_dynamic.len());
        let mut renewals = Vec::with_capacity(peering_dynamic.len());
        for spec in peering_dynamic {
            let trust = node.authorize_dynamic_peering(
                spec.expectation,
                spec.remote_root,
                spec.declaration,
                &spec.observations,
                initial,
            )?;
            let mut config = crate::peering::DynamicLinkConfig {
                local_grant: spec.grant,
                transit_grants: spec.transit_grants,
                local_declaration: spec.renewal.as_ref().map(|(_, delegation, _)| {
                    std::sync::Arc::new(delegation.declaration.clone())
                }),
                trust,
                endpoints: spec.endpoints,
                export_prefixes: spec.export_prefixes,
                import_prefixes: spec.import_prefixes,
            };
            let withdrawals = transit::restore(node, &service_dir, &mut config, initial)?;
            links.push(config);
            renewals.push((spec.renewal, spec.grant_file, spec.import_files, withdrawals));
        }
        for (context, (renewal, file, (declaration, observations, expectation), withdrawals)) in node.register_dynamic_links(links)?.into_iter().zip(renewals) {
            let link = node.peering.dynamic_links.get_mut(&context.bytes()).expect("registered link");
            for notice in withdrawals {
                link.install_remote_withdrawal(notice)?;
            }
            link.transit_dirty = false;
            if let Some((authority, delegation, local_file)) = renewal {
                node.enable_link_grant_renewal(context, authority, delegation, initial)?;
                let link = node.peering.dynamic_links.get_mut(&context.bytes()).expect("registered link");
                link.watch_import(declaration, observations, expectation);
                rotation_files.push((context, local_file, file, link.local_grant.declaration));
            } else {
                grant_files.push((context, file));
            }
        }
        let guest_policy = guest.as_ref().and(host.as_ref()).cloned();
        let bridge = match host {
            Some(policy) => {
                let mtu = if node.transports.tcp_only {
                    bee_core::packetizer::DEFAULT_INNER_MTU
                } else {
                    host_tun_mtu(crate::bind::discover().ok()
                        .and_then(|current| crate::bind::member_tun_mtu(&current, &binds, &bind_interfaces, &policy.tun_name)), host_ipv6)
                };
                let (tun, routes, tun_index) = super::host::open(policy, mtu)?;
                startup_stage("tun_open");
                last_host_mtu = Some(mtu);
                node.exclude_tun_pmtu(tun_index);
                node.transports.tun_mtu = tun.mtu();
                Bridge::host(tun, routes)
            }
            None => Bridge::default(),
        };
        let guest = guest.map(|(bind, budget)| {
            let policy = guest_policy.ok_or(Error::Invalid("GUEST_HOST_REQUIRES_HOST_MODE"))?;
            super::guest::member::Member::open(node, bind, budget, policy)
        }).transpose()?;
        Ok((bridge, guest))
    })?;
    let tun_name = bridge.tun_name().map(str::to_owned);
    // 自有 TUN 属于硬禁止档：显式声明也不能把它当作出口。
    if let Some(name) = &tun_name
        && bind_interfaces.iter().flatten().any(|bound| bound == name)
    {
        return Err(Error::Invalid("BIND_USES_OWN_TUN"));
    }
    let mut dns_published = dns_members(&node);
    if let Some(address) = dns_bind {
        dns = Some(super::dns::DnsServer::bind(
            address,
            super::dns::member_zone(super::dns::DEFAULT_DOMAIN, super::dns::DEFAULT_TTL, dns_published.iter().copied()),
        ).await?);
    }
    if connectivity.needs_management() {
        let deadline = host_start + Duration::from_secs(5);
        let prepared: Result<bool> = async {
            loop {
                if Instant::now() >= deadline {
                    return Err(Error::Invalid("CONNECTIVITY_STARTUP_TIMEOUT"));
                }
                let now = host_start.elapsed().as_millis() as u64;
                let wall = wall()?;
                node.poll(wall, now)?;
                if let Some(server) = &dns {
                    publish_dns(&node, server, &mut dns_published);
                }
                if let Some(permit) = &node.native_io.native { permit.check()?; }
                if bridge.prepare(&mut node, now)? {
                    if let Some(server) = &dns {
                        publish_dns(&node, server, &mut dns_published);
                    }
                    return Ok(true);
                }
                tokio::select! {
                    _ = stop_signal(&mut signals) => return Ok(false),
                    ready = node.ready() => ready?,
                    ready = std::future::poll_fn(|cx| bridge.poll_ready(cx)) => ready?,
                    _ = tokio::time::sleep(Duration::from_millis(5)) => {},
                }
            }
        }.await;
        if !prepared? {
            return bridge.close_host();
        }
    }
    let mut queued_command = None;
    let mut deferred_response: Option<(Result<Value>, tokio::sync::oneshot::Sender<Value>)> = None;
    let start = host_start;
    let mut proxies = std::collections::BTreeMap::<[u8; 16], ManagedProxy>::new();
    let mut exposures = std::collections::BTreeMap::<[u8; 16], ManagedExposure>::new();
    let mut retiring = RetiringProxies::default();
    let mut establishing = EstablishState::default();
    let mut udp_buffer = vec![[0; 65536]; crate::native::UDP_BATCH];
    let mut next_proxy_refresh = 0;
    let mut next_bind_refresh = 0;
    let mut network_changes = (!node.transports.tcp_only && binds.iter().any(|a| !a.ip().is_loopback()))
        .then(network::Changes::listen);
    let watch_binds = host_mode || network_changes.is_some() || bind_interfaces.iter().any(Option::is_some);
    let mut transit_writer = transit::Writer::default();
    let mut next_grant_refresh = 0;
    let mut next_rotation = 0;
    let mut stop = false;
    let mut transport = match tcp_config {
        None => None,
        Some(config) => match super::transport::Transport::open(&node, config) {
            Ok(transport) => Some(transport),
            Err(error) => {
                // A partially opened transport closes the shared capability before retirement.
                if let Some(permit) = &node.native_io.native {
                    permit.close();
                }
                let _ = node.poll(initial, 0);
                return Err(error);
            }
        },
    };
    let result: Result<()> = async {
    // Defer optional I/O until transports open, and keep failed starts inside backend cleanup.
    let now = start.elapsed().as_millis() as u64;
    if host_mode && !node.transports.tcp_only && node.native_io.native.is_none() {
        node.crypto = std::sync::Arc::new(crate::crypto::Workers::new()?);
    }
    connectivity.start(&mut node, now)?;
    let publish_startup = |event: &str, node: &Node, wall| -> Result<()> {
        if host_mode && event == "ready" {
            notify_systemd_ready()?;
        }
        let _ = emit(json!({"event":event,"node":hex(&node.id()),"public":hex(&node.identity.public()),"network":hex(&node.trust.network),"bind":node.addresses()?,"node_ipv4":node.business_ip(node.id(), false, wall),"node_ipv6":node.business_ip(node.id(), true, wall),"mode":if host_mode { "host" } else { "userspace" },"tun":tun_name,"path_mode":path_mode.as_str(),"policy":node.policy_name()}));
        Ok(())
    };
    let startup_wall = wall()?;
    let mut peering_route_seen = false;
    let mut ready = emit_startup(host_mode, &mut node, |node| bridge.prepare(node, now), |node, event| publish_startup(event, node, startup_wall))?;

        while !stop {
            inputs.check().await?;
            tokio::select! { biased; _ = stop_signal(&mut signals) => break, _ = std::future::ready(()) => {} }
            retiring.reap(false).await?;
            let now = start.elapsed().as_millis() as u64;
            let wall = wall()?;
            gateway_resolver.tick(&mut node, now);
            if now >= next_rotation && (!rotation_files.is_empty() || !issuer_files.is_empty()) && node.management_ready() {
                next_rotation = now.saturating_add(1000);
                if let Err(error) = node.refresh_issuer(&issuer_files, wall) { node.record_drop(error); }
                for (context, local, file, digest) in &mut rotation_files {
                    if let Err(error) = node.refresh_import(*context, wall) { node.record_drop(error); }
                    if let Err(error) = node.refresh_renewal(*context, local, wall) { node.record_drop(error); }
                    if let Some(link) = node.peering.dynamic_links.get(&context.bytes())
                        && link.local_grant.declaration != *digest {
                        match publish_rotation_grant(file, *digest, &link.local_grant) {
                            Ok(()) => *digest = link.local_grant.declaration,
                            Err(error) => node.record_drop(error),
                        }
                    }
                }
            }
            if now >= next_grant_refresh {
                transit_writer.flush(&mut node, &service_dir, false).await?;
                next_grant_refresh = now.saturating_add(5_000);
                for (context, file) in &grant_files {
                    if let Err(error) = refresh_grant_file(&mut node, *context, file, wall) {
                        node.record_drop(error);
                    }
                }
            }
            if watch_binds && now >= next_bind_refresh {
                next_bind_refresh = now.saturating_add(1_000);
                let current = crate::bind::discover();
                let links_changed = current.as_ref().is_ok_and(|interfaces| {
                    network::Bindings {
                        addresses: &mut binds,
                        names: &bind_interfaces,
                        automatic: automatic_binds,
                        literals: &literal_binds,
                    }.refresh(&mut node, interfaces, transport.is_none(), wall, now)
                });
                if current.is_err() && bind_interfaces.iter().any(Option::is_some) {
                    node.set_bind_stale(true);
                }
                if links_changed {
                    #[cfg(feature = "connectivity-mapping")]
                    connectivity.refresh_mapping(&mut node, &binds, now);
                    node.invalidate_local_publication();
                    #[cfg(feature = "connectivity-dht")]
                    node.discovery_revoke_announcement();
                }
                if network_changes.as_mut().is_some_and(|watch| watch.poll(links_changed, wall, now)) {
                    node.transports.reset_path_mtu(now);
                    connectivity.network_changed(&mut node);
                    for lookup in &mut gateway_resolver.lookups {
                        lookup.next_lookup = now;
                    }
                    if let Err(error) = node.probe_all(wall, now) {
                        node.record_drop(error);
                    }
                }
                if !node.transports.tcp_only && let Some(name) = bridge.tun_name() {
                    let requested = host_tun_mtu(current.as_ref().ok()
                        .and_then(|current| crate::bind::member_tun_mtu(current, &binds, &bind_interfaces, name)), host_ipv6);
                    if last_host_mtu != Some(requested) {
                        node.transports.tun_mtu = bridge.refresh_owned_mtu(requested)?;
                        last_host_mtu = Some(requested);
                    }
                }
            }
            // A probe with no answer must not block the next attempt forever: the lab controller
            // expires half-open handshakes itself, and a native loop has no other mechanism.
            if node.expire_initial_handshakes(now) > 0 {
                let _ = emit(json!({"event":"handshake_expired"}));
            }
            node.poll_with_buffer(wall, now, &mut udp_buffer)?;
            if let Some(server) = &dns {
                publish_dns(&node, server, &mut dns_published);
            }
            #[cfg(feature = "connectivity-mapping")]
            connectivity.poll_mapping(&mut node, now).await;
            connectivity.poll(&mut node, now)?;
            node.check_host_routes()?;
            if node.native_io.native.as_ref().is_some_and(|permit| permit.check().is_err()) {
                return Err(Error::Invalid("NATIVE_CAPABILITY_CLOSED"));
            }
            if node.management_pending() || node.service_pending() {
                pause_proxies(&proxies, &exposures);
                next_proxy_refresh = now;
            }
            // 已有连接、授权和路由已由本批 poll 更新。先收发业务包，再建立新连接。
            if transport.is_some() {
                node.transport_policy().check_alive()?;
            }
            if host_mode && !peering_route_seen && !node.peering_routes().is_empty() {
                startup_stage("peering_route_available");
                peering_route_seen = true;
            }
            bridge.pump(&mut node, wall, now)?;
            for event in establish(&mut node, wall, now, &mut establishing) {
                // A closed stdout must not stop the next establishment attempt.
                let _ = emit(event);
            }
            if let Some(transport) = &mut transport {
                transport.tick(&mut node, wall, now)?;
            }
            node.poll_publications(wall, now)?;
            if !ready && node.kernel_route_version().is_some()
                && [false, true].into_iter().any(|v6| node.business_ip(node.id(), v6, wall).is_some())
            {
                node.resume_initial_requests(None, now);
                publish_startup("ready", &node, wall)?;
                ready = true;
            }
            rpc.tick(&mut node, wall, now).await;
            let mut context = super::mgmt_api::Context { node: &mut node, connectivity: &mut connectivity, wall, now,
                bridge: &bridge,
                running: Running::new(&mut proxies, &mut exposures, &mut retiring, host_mode, guest.as_ref()) };
            if let Some((reply, id, journal, key)) = rpc.poll_journal(&mut context).await {
                *stop_reply = Some((reply, Some((id, journal, key))));
                break;
            }
            node.bench_tick(now);
            if let Some(active) = &mut guest && let Err(error) = active.pump(&mut node, wall, now) {
                if let Err(cleanup) = active.close(&mut node, wall, now) {
                    let _ = emit(json!({"event":"guest_cleanup_failed","reason":cleanup.to_string()}));
                }
                guest = None;
                let _ = emit(json!({"event":"guest_host_disabled","reason":error.to_string()}));
            }
            if !node.management_pending() && !node.service_pending() && now >= next_proxy_refresh {
                maintain_proxies(&mut node, &mut proxies, wall, now);
                maintain_exposures(&mut node, &mut exposures, wall, now, &mut retiring);
                next_proxy_refresh = now.saturating_add(100);
            }

            if !node.service_pending()
                && let Some((response, reply)) = deferred_response.take()
            {
                let durable = node.service_plane.as_ref().map(|plane| plane.store.ensure_healthy()).unwrap_or(Ok(()));
                reply_to(reply, durable.and(response));
            }
            for _ in 0..16 {
                if node.service_pending() || deferred_response.is_some() { break; }
                let input = match queued_command.take().map(Ok).unwrap_or_else(|| inputs.receiver.try_recv()) {
                    Ok(Some(input)) => input,
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    _ => return Err(Error::Invalid("CONTROL_LISTENER_STOPPED")),
                };
                let super::control::Request { bytes, reply, admin, mut subscription } = input;
                // 订阅连接的内部动作先于 envelope 解析：它只由本机已认证连接构造，
                // 外部 JSON 没有对应分支。已登记的后续拉取在这里消费；首帧登记继续走
                // 下面的 typed 分派，由 `handle` 建位置并用同一授权视图回帧。
                if matches!(
                    &subscription,
                    Some(super::control::Subscription::Next { .. })
                ) {
                    let Some(
                        next @ super::control::Subscription::Next { number, .. },
                    ) = subscription.take()
                    else {
                        continue;
                    };
                    {
                        let mut context = super::mgmt_api::Context { node: &mut node, connectivity: &mut connectivity, wall, now,
                            bridge: &bridge,
                            running: Running::new(&mut proxies, &mut exposures, &mut retiring, host_mode, guest.as_ref()) };
                        rpc.subscription(number, next, reply, &mut context);
                    }
                    continue;
                }
                if let Some(request) = super::mgmt_api::parse(&bytes, admin.is_some()) {
                    match request {
                        Err(response) => { let _ = reply.send(response); }
                        Ok(request) => {
                            let mut context = super::mgmt_api::Context { node: &mut node, connectivity: &mut connectivity, wall, now,
                                bridge: &bridge,
                                running: Running::new(&mut proxies, &mut exposures, &mut retiring, host_mode, guest.as_ref()) };
                            if let Some((reply, id, journal, key)) = rpc.handle(request, reply, admin, subscription, &mut context) {
                                *stop_reply = Some((reply, Some((id, journal, key))));
                                stop = true;
                                break;
                            }
                        }
                    }
                    continue;
                }
                let command:Result<Value>=serde_json::from_slice::<Value>(&bytes).map_err(|_|bad()).and_then(|v|{
                let op=text(&v,"op")?;match op {
                    "status"=>{
                        keys(&v,&["op"])?;
                        Ok(json!({
                            "event":"status",
                            "alias":node.alias,
                            // Same value the `ready` line reports, so `show`/`stats` can state how
                            // this node is bound instead of guessing from a local configuration.
                            "policy":node.policy_name(),
                            "kernel_relay":node.kernel_status(crate::dco::Mode::Relay),
                            "kernel_endpoint":node.kernel_status(crate::dco::Mode::Endpoint),
                            "kernel_dataplane":node.kernel_statistics(),
                            "members":node.trust.members.len(),
                            "peers":peer_status(&node,now),
                            "bridge":bridge.stats,
                            "mesh":{"sent_data":node.stats.sent_data,"delivered":node.stats.delivered,"wire_sent_data":node.stats.wire_sent_data,"dropped":node.stats.dropped,"drop_reasons":node.stats.drop_reasons,
                                "reassembly_expired":node.reassembler.expired_groups(),
                                "reassembly_evicted":node.reassembler.evicted_groups(),
                                "udp_sockets":udp_sockets(&node),
                                "udp_sent_frames":node.stats.udp_sent_frames,"tcp_sent_frames":node.stats.tcp_sent_frames,"tcp_sent_frames_semantics":"legacy_enqueued_frames","tcp_received_frames":node.stats.tcp_received_frames,"control_errors":node.stats.control_errors,
                                "stun_requests":node.stats.stun_requests,"stun_replies":node.stats.stun_replies,"stun_rejected":node.stats.stun_rejected},
                            "capability":json!({
                                // A closed or absent native capability is stated explicitly: an
                                // empty bind list alone could be misread as "just no paths yet".
                                "native":node.native_io.native.is_some(),
                                // check() is the authoritative admission test, so a retired or
                                // sticky-closed capability reports closed here.
                                "closed":node.native_io.native.as_ref().is_some_and(|p|p.check().is_err()),
                            }),
                            "scheduler":scheduler_status(&node,now),
                            "peering":peering_status(&node,wall,now),
                            "path_metrics":node.path_metrics().into_iter().take(64).map(|(path,metrics)|json!({"path":hex(&path),"metrics":metrics})).collect::<Vec<_>>(),
                            "path_metrics_total":node.resources().path_metrics,
                            "path_metrics_report_limit":64,
                            "path_metrics_transport_order":["udp4","udp6","tcp4","tcp6"],
                            "path_quality_source":"host_confirmed_application_probe",
                            "diagnostics":diagnostics(&node,now)?,
                            "connectivity":super::connectivity::status(&mut node,now),
                            "topology":topology_view(&node,wall,now)?,
                        }))
                    },
                    "statistics"=>{
                        keys(&v,&["op"])?;
                        let relay_punch_events: Vec<_> = node.relay_punch_events().map(|event| {
                            json!({"message_id":hex(&event.message_id),"at_ms":event.at_ms,"outcome":event.outcome})
                        }).collect();
                        Ok(json!({"event":"statistics","mode":statistics_mode,"snapshot":node.statistics_snapshot(wall,now),"relay_punch_events":relay_punch_events,"counter_names":crate::telemetry::Counter::ALL.map(|counter|counter.name()).to_vec(),"gauge_names":crate::telemetry::Gauge::ALL.map(|gauge|gauge.name()),"drop_reasons":crate::telemetry::DropReason::ALL.map(|reason|reason.name()),"mapping_failure_reasons":crate::telemetry::MappingFailure::ALL.map(|reason|reason.name()),"lookup_size_buckets":crate::telemetry::LookupSize::ALL.map(|bucket|bucket.name()),"claim_states":crate::telemetry::CLAIM_STATES,"histogram_names":crate::telemetry::HistogramKind::ALL.map(|kind|kind.name()),"histogram_bounds_us":crate::telemetry::BOUNDS_US,"transport_order":["udp4","udp6","tcp4","tcp6"]}))
                    },
                    "config_submit"=>{
                        keys(&v,&["op","body"])?;let raw=text(&v,"body")?;
                        if raw.len()>2*bee_core::management::MAX_OP || raw.len()%2!=0 || !raw.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err(bad());}
                        let bytes=(0..raw.len()).step_by(2).map(|i|u8::from_str_radix(&raw[i..i+2],16).map_err(|_|bad())).collect::<Result<Vec<_>>>()?;
                        let proposal=bee_core::management::Op::decode(&bytes)?;let id=proposal.id()?;node.submit_config(proposal,wall,now)?;
                        Ok(json!({"event":"config_queued","id":hex(&id),"committed":false}))
                    },
                    "config_status"=>{keys(&v,&["op"])?;let state=node.management_state().ok_or(Error::Invalid("MANAGEMENT_NOT_ENABLED"))?;let view=node.address_view();Ok(json!({"event":"config_status","head":state.head().0,"head_id":hex(&state.head().1),"digest":hex(&state.digest()?),"acl_materialized":node.management_ready(),"address_forwarding_ready":node.managed_business_ready(),"kernel_route_version":node.kernel_route_version(),"business_materialized":node.kernel_route_version().is_some(),"addresses":view.map(|view|view.entries.into_iter().map(|entry|json!({"id":hex(&entry.id),"node":hex(&entry.node),"address":entry.address,"kind":entry.kind as u8,"valid_until":entry.valid_until})).collect::<Vec<_>>()).unwrap_or_default()}))},
                    "stun"|"stun_status"=>stun_command(&mut node,&v,now),
                    #[cfg(feature="connectivity-dht")]
                    "dht_seeds_refresh"=>dht_seeds_refresh_command(&mut node,&v),
                    #[cfg(feature="connectivity-dht")]
                    "dht_secret_rotate"=>{
                        keys(&v,&["op","overlap_ms"])?;
                        let overlap = if v.get("overlap_ms").is_some() { number(&v,"overlap_ms")? } else { 0 };
                        node.rotate_discovery_secret(overlap)?;
                        Ok(json!({"event":"dht_secret_rotation_queued","overlap_ms":overlap}))
                    },
                    // Local intent only: drops this node's own demand so the same controller and
                    // path machinery must rebuild it. No peer state, grant or Trust is edited.
                    "disconnect"=>{
                        keys(&v,&["op","peer"])?;
                        let peer=decode::<32>(text(&v,"peer")?)?;
                        if peer==node.id(){return Err(bad());}
                        node.disconnect_mesh(peer,wall,now)?;
                        Ok(json!({"event":"disconnected","peer":hex(&peer)}))
                    },
                    "definition"=>{keys(&v,&["op","body","expires"])?;let d=bee_core::service::registry::Definition::decode_body(&body(&v)?)?;let id=node.submit_service_definition(d,number(&v,"expires")?,wall,now)?;Ok(json!({"event":"definition","id":hex(&id)}))},
                    "instance"=>{keys(&v,&["op","body"])?;let i=bee_core::service::registry::Instance::decode_body(&body(&v)?)?;let id=node.submit_service_instance(i,wall,now)?;Ok(json!({"event":"instance","id":hex(&id)}))},
                    "policy"=>{keys(&v,&["op","body","expires"])?;let e=policy::Event::decode_body(&body(&v)?)?;let id=node.submit_policy(e,number(&v,"expires")?,wall,now)?;Ok(json!({"event":"policy","id":hex(&id)}))},
                    "candidates"=>{keys(&v,&["op","service"])?;let service=decode::<16>(text(&v,"service")?)?;let list=node.service_candidates(service,wall,now)?;Ok(json!({"event":"candidates","items":list.iter().map(|c|json!({"node":hex(&c.target),"port":c.port,"definition":hex(&c.definition),"instance":hex(&c.instance)})).collect::<Vec<_>>()}))},
                    "proxy"=>{
                        keys(&v,&["op","service","ipv6"])?;
                        let service=decode::<16>(text(&v,"service")?)?;let family6=v.get("ipv6").and_then(Value::as_bool).ok_or_else(bad)?;
                        let mut running=Running::new(&mut proxies,&mut exposures,&mut retiring,host_mode,guest.as_ref());
                        let listen=running.bind_proxy(&mut node,service,family6,wall,now).map_err(legacy_proxy_error)?;
                        Ok(json!({"event":"proxy","listen":listen,"service":hex(&service)}))
                    }
                    "stop_proxy"=>{
                        keys(&v,&["op","service"])?;let service=decode::<16>(text(&v,"service")?)?;
                        let mut running=Running::new(&mut proxies,&mut exposures,&mut retiring,host_mode,guest.as_ref());
                        if !running.stop_proxy(service){return Err(bad());}
                        Ok(json!({"event":"proxy_stopped","service":hex(&service)}))
                    }
                    "proxy_status"=>{
                        keys(&v,&["op","service"])?;let service=decode::<16>(text(&v,"service")?)?;
                        let p=proxies.get(&service).ok_or_else(bad)?;let s=p.proxy.stats();
                        Ok(json!({"event":"proxy_status","active":s.active,"bytes":s.bytes,"accepted":s.accepted,"rejected":s.rejected,"selections":s.backend_selections,"healthy":s.healthy_backends,"backends":s.backends.iter().map(|b|json!({"addr":b.addr,"healthy":b.healthy,"selected":b.selected})).collect::<Vec<_>>()}))
                    }
                    "guest_resource"=>{keys(&v,&["op","guest","local_service"])?;let resource=bee_core::service::grant::guest_service_id(node.trust.network,&decode::<32>(text(&v,"guest")?)?,&decode::<16>(text(&v,"local_service")?)?);Ok(json!({"event":"guest_resource","id":hex(&resource)}))}
                    "guest_grant"=>{keys(&v,&["op","body","expires"])?;let grant=bee_core::service::grant::Grant::decode_body(&body(&v)?,node.trust.network)?;let id=node.submit_guest_grant(grant,number(&v,"expires")?,wall,now)?;Ok(json!({"event":"guest_grant","id":hex(&id)}))}
                    "guest_bundle"=>{keys(&v,&["op","grant","index"])?;let bundle=node.guest_bundle(decode::<32>(text(&v,"grant")?)?,usize::try_from(number(&v,"index")?).map_err(|_|bad())?,wall,now)?;Ok(json!({"event":"guest_bundle","bundle":bundle}))}
                    "guest_status"=>{keys(&v,&["op"])?;Ok(guest.as_ref().map(|g|g.status()).unwrap_or_else(||json!({"event":"guest_host_status","enabled":false,"bindings":[]})))}
                    "exposure_lease"=>{keys(&v,&["op","body","expires"])?;let lease=bee_core::service::exposure::Lease::decode_body(&body(&v)?)?;let id=node.submit_exposure_lease(lease,number(&v,"expires")?,wall,now)?;Ok(json!({"event":"exposure_lease","id":hex(&id)}))}
                    "withdraw"=>{keys(&v,&["op","kind","target"])?;let kind=u8::try_from(number(&v,"kind")?).map_err(|_|bad())?;let id=node.submit_service_withdrawal(kind,decode::<32>(text(&v,"target")?)?,wall,now)?;Ok(json!({"event":"withdrawn","id":hex(&id)}))}
                    "revoke"=>{keys(&v,&["op","kind","target"])?;let kind=u8::try_from(number(&v,"kind")?).map_err(|_|bad())?;let id=node.submit_guest_revocation(bee_core::service::grant::Revocation {target_kind:kind,target:decode::<32>(text(&v,"target")?)?},wall,now)?;Ok(json!({"event":"revoked","id":hex(&id)}))}
                    "expose"=>{
                        keys(&v,&["op","exposure"])?;
                        if !exposure_enabled{return Err(Error::Invalid("EXPOSURE_DISABLED"));}
                        let id=decode::<16>(text(&v,"exposure")?)?;
                        let mut running=Running::new(&mut proxies,&mut exposures,&mut retiring,host_mode,guest.as_ref());
                        let listen=running.bind_exposure(&mut node,id,None,wall,now)?;
                        Ok(json!({"event":"exposed","exposure":hex(&id),"listen":listen}))
                    }
                    "exposure_status"=>{keys(&v,&["op","exposure"])?;let id=decode::<16>(text(&v,"exposure")?)?;let entry=exposures.get(&id);Ok(match entry {Some(e)=>{let s=e.proxy.stats();json!({"event":"exposure_status","listening":true,"active":s.active,"accepted":s.accepted,"rejected":s.rejected,"bytes":s.bytes,"selections":s.backend_selections})},None=>json!({"event":"exposure_status","listening":false,"active":0})})}
                    "stop_exposure"=>{keys(&v,&["op","exposure"])?;let id=decode::<16>(text(&v,"exposure")?)?;if !retire_exposure(&mut exposures,&mut retiring,id){return Err(bad());}Ok(json!({"event":"exposure_stopped"}))}
                    "stop"=>{keys(&v,&["op"])?;stop=true;Ok(json!({"event":"stopping"}))},
                    "bench_start"=>{
                        keys(&v,&["op","target","channel"])?;
                        let target=text(&v,"target")?;
                        let peer=match target.parse::<std::net::IpAddr>() {
                            Ok(address)=>bridge.bench_resolve(&node,address,now)?,
                            Err(_)=>decode::<32>(target)?,
                        };
                        let channel=v.get("channel").map(|_|text(&v,"channel")).transpose()?;
                        node.bench_start(peer,channel,now)
                    },
                    "bench_status"=>{
                        keys(&v,&["op","run_id"])?;
                        let id=u32::from_be_bytes(decode::<4>(text(&v,"run_id")?)?);
                        node.bench_status(id)
                    },
                    _=>Err(Error::Invalid("SERVICE_COMMAND_NOT_ALLOWED")),
                }
            });
                if node.management_pending() || node.service_pending() {
                    pause_proxies(&proxies, &exposures);
                    next_proxy_refresh = now;
                }
                if node.service_pending() {
                    if matches!(&command, Err(Error::Invalid("SERVICE_COMMIT_BUSY"))) {
                        queued_command = Some(Some(super::control::Request {
                            bytes,
                            reply,
                            admin,
                            subscription: None,
                        }));
                    } else {
                        deferred_response = Some((command, reply));
                    }
                    break;
                }
                if stop && command.is_ok() {
                    *stop_reply = Some((reply, None));
                    break;
                }
                reply_to(reply, command);
            }
            if stop { break; }
            let commands_enabled = queued_command.is_none() && deferred_response.is_none() && !node.service_pending();
            let delay = if node.bench.running() {
                bridge.maintenance_delay().min(Duration::from_millis(10))
            } else {
                bridge.maintenance_delay()
            };
            if let Some(server) = &dns {
                publish_dns(&node, server, &mut dns_published);
            }
            let next_command = tokio::select! {
                biased;
                _ = stop_signal(&mut signals) => { break; },
                command = inputs.receiver.recv(), if commands_enabled => Some(command.flatten()),
                ready = std::future::poll_fn(|cx| {
                let mut readiness = crate::runtime::Readiness::default();
                readiness.add(node.poll_ready(cx).map(|result| result.map_err(|error| std::io::Error::other(error.to_string()))));
                if network_changes.as_mut().is_some_and(|watch| watch.notified(cx, now, &mut node)) {
                    next_bind_refresh = 0;
                    readiness.add(std::task::Poll::Ready(Ok(())));
                }
                readiness.add(bridge.poll_ready(cx));
                if let Some(transport) = &mut transport {
                    readiness.add(transport.poll_ready(cx));
                }
                if let Some(guest) = &mut guest {
                    readiness.add(guest.poll_ready(cx));
                }
                readiness.finish()
                }) => { ready?; None },
                // 每批都有固定的工作量上限；就绪的业务 I/O 优先，未就绪时直接推进测速。
                _ = tokio::task::yield_now(), if bridge.delivery_pending() || node.bench.sending() => None,
                _ = tokio::time::sleep(delay) => None,
            };
            if next_command.is_some() { queued_command = next_command; }
        }
        Ok(())
    }.await;
    let relay_cleanup = node.stop_kernel_relay(wall().unwrap_or(initial), start.elapsed().as_millis() as u64);
    let endpoint_cleanup = node.stop_kernel_endpoint(wall().unwrap_or(initial), start.elapsed().as_millis() as u64);
    // 先结束本节点所有计算任务，再释放运输与主机设备。
    node.crypto = Default::default();
    let dns_cleanup = match dns.take() {
        Some(server) => server.shutdown().await.map_err(Error::from),
        None => Ok(()),
    };
    rpc.cancel_waiters();
    inputs.stop_accepting();
    rpc.shutdown_journal().await;
    let reload_cleanup = rpc.shutdown_reload().await;
    // TCP teardown closes the shared Native permit; release owned backends before that.
    let connectivity_cleanup = super::connectivity::shutdown(&mut node).await;
    connectivity_closed = true;
    let guest_cleanup = guest.as_mut().map_or(Ok(()), |active| {
        active.close(&mut node, wall().unwrap_or(initial), start.elapsed().as_millis() as u64)
    });
    let host_cleanup = bridge.close_host();
    if let Some(transport) = &mut transport {
        transport.close_async().await;
        // Retire native Node state only after every owned connect result and task is gone.
        let _ = node.poll(
            wall().unwrap_or(initial),
            start.elapsed().as_millis() as u64,
        );
    }
    for entry in exposures.values() { entry.proxy.cancel(); }
    for entry in proxies.values() { entry.proxy.cancel(); }
    let mut proxy_cleanup = Ok(());
    for entry in exposures.values() { proxy_cleanup = proxy_cleanup.and(entry.proxy.close_async().await.map_err(Error::from)); }
    for entry in proxies.values() { proxy_cleanup = proxy_cleanup.and(entry.proxy.close_async().await.map_err(Error::from)); }
    drop(exposures);
    drop(proxies);
    proxy_cleanup = proxy_cleanup.and(retiring.reap(true).await);
    let transit_cleanup = transit_writer.flush(&mut node, &service_dir, true).await;
    let service_cleanup = node.shutdown_service().await.and(transit_cleanup);
    service_closed = true;
    if let Some((response, reply)) = deferred_response {
        let response = match &service_cleanup {
            Ok(()) => response,
            Err(_) => Err(Error::Invalid("SERVICE_PERSISTENCE_FAILED")),
        };
        reply_to(reply, response);
    }
    result.and(dns_cleanup)?;
    relay_cleanup?;
    endpoint_cleanup?;
    reload_cleanup?;
    connectivity_cleanup?;
    host_cleanup?;
    guest_cleanup?;
    proxy_cleanup?;
    service_cleanup?;
    stopped_event = Some(
        json!({"event":"stopped","scheduler":scheduler_status(&node,start.elapsed().as_millis() as u64),"path_metrics_total":node.resources().path_metrics,"path_metrics_report_limit":64,"path_metrics":node.path_metrics().into_iter().take(64).map(|(path,metrics)|json!({"path":hex(&path),"metrics":metrics})).collect::<Vec<_>>(),"bridge":bridge.stats,"mesh":{"sent_data":node.stats.sent_data,"delivered":node.stats.delivered,"wire_sent_data":node.stats.wire_sent_data,"dropped":node.stats.dropped,"drop_reasons":node.stats.drop_reasons}}),
    );
    Ok(())
    }.await;
    let dns_cleanup = match dns.take() {
        Some(server) => server.shutdown().await.map_err(Error::from),
        None => Ok(()),
    };
    inputs.stop_accepting();
    rpc.shutdown_journal().await;
    let reload_cleanup = rpc.shutdown_reload().await;
    // Also run on failures during startup after service state has been opened.
    let cleanup = if service_closed {
        Ok(())
    } else {
        node.shutdown_service().await
    };
    let connectivity_cleanup = if connectivity_closed {
        Ok(())
    } else {
        super::connectivity::shutdown(&mut node).await
    };
    if let Some(permit) = &node.native_io.native {
        permit.close();
        let _ = node.poll(wall().unwrap_or(initial), 0);
    }
    let management_cleanup = node.shutdown_management().await;
    outcome
        .and(reload_cleanup)
        .and(cleanup)
        .and(connectivity_cleanup)
        .and(management_cleanup)
        .and(dns_cleanup)?;
    if let Some(event) = stopped_event {
        let _ = emit(event);
    }
    Ok(())
}

#[cfg(test)]
#[path = "runtime_api_tests.rs"]
mod api_tests;
#[cfg(test)]
mod tests {
    use super::{
        member_config::{parse_aggregate, parse_path_mode, statistics_config},
        *,
    };
    use crate::{fs::read_protected as protected, identity};
    use bee_core::membership::{TICKET_LEN, TicketClaims};
    use std::path::PathBuf;

    #[test]
    fn host_tun_mtu_respects_inner_family_and_unknown_capacity() {
        assert_eq!(host_tun_mtu(Some(1208), false), 1208);
        assert_eq!(host_tun_mtu(Some(1188), true), 1280);
        assert_eq!(host_tun_mtu(Some(1428), true), 1428);
        assert_eq!(host_tun_mtu(None, false), 1280);
    }

    #[test]
    fn scheduler_device_uses_actual_udp_socket_binding() {
        use bee_core::transport::TransportKind::{Tcp4, Udp4};
        use std::os::fd::AsRawFd;
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let local = socket.local_addr().unwrap();
        assert_eq!(bound_device(Some(&socket), Udp4, local), None);
        assert_eq!(bound_device(None, Udp4, local), None);
        // SAFETY: socket 和 NUL 结尾的设备名在调用期间有效。
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                c"lo".as_ptr().cast(),
                3,
            )
        };
        if result == 0 {
            assert_eq!(
                bound_device(Some(&socket), Udp4, local).as_deref(),
                Some("lo")
            );
            assert_eq!(
                bound_device(Some(&socket), Udp4, "0.0.0.0:1".parse().unwrap()),
                None
            );
            assert_eq!(bound_device(Some(&socket), Tcp4, local), None);
        }
    }

    #[test]
    fn statistics_modes_are_explicit_and_feature_gated() {
        assert_eq!(statistics_config(None).unwrap(), ("builtin", None));
        for mode in ["off", "builtin"] {
            let value = json!({"mode":mode});
            assert_eq!(statistics_config(Some(&value)).unwrap(), (mode, None));
            assert!(
                statistics_config(Some(
                    &json!({"mode":mode,"endpoint":"http://127.0.0.1:4318"})
                ))
                .is_err()
            );
        }
        for value in [
            json!(null),
            json!({"mode":"unknown"}),
            json!({"mode":"builtin","label":"secret"}),
        ] {
            assert!(statistics_config(Some(&value)).is_err());
        }
        let value = json!({"mode":"otel","endpoint":"http://127.0.0.1:4318"});
        #[cfg(feature = "otel")]
        assert_eq!(
            statistics_config(Some(&value)).unwrap(),
            ("otel", Some("http://127.0.0.1:4318"))
        );
        #[cfg(not(feature = "otel"))]
        assert!(matches!(
            statistics_config(Some(&value)),
            Err(Error::Invalid("OTEL_FEATURE_DISABLED"))
        ));
    }
    #[cfg(feature = "otel")]
    #[test]
    fn otel_config_reuses_exporter_endpoint_validation_without_exposing_values() {
        for endpoint in [
            "https://127.0.0.1:4318",
            "http://name:private-value@127.0.0.1:4318",
            "http://127.0.0.1:4318?token=private-value",
            "http://:4318",
        ] {
            let config = json!({"mode":"otel", "endpoint":endpoint});
            let error = statistics_config(Some(&config)).unwrap_err().to_string();
            assert!(error.ends_with("OTEL_BAD_ENDPOINT: $.statistics.endpoint"));
            assert!(!error.contains(endpoint) && !error.contains("private-value"));
        }
    }

    #[test]
    fn scheduler_mode_is_explicit_and_does_not_enable_aggregation() {
        use bee_path::manager::ScheduleMode;
        assert_eq!(parse_path_mode(None).unwrap(), ScheduleMode::Failover);
        assert_eq!(
            parse_path_mode(Some(&json!("flow_balance"))).unwrap(),
            ScheduleMode::FlowBalance
        );
        assert_eq!(
            parse_path_mode(Some(&json!("aggregate"))).unwrap(),
            ScheduleMode::Aggregate
        );
        assert!(parse_aggregate(None, ScheduleMode::Aggregate).is_err());
        assert!(
            parse_aggregate(None, ScheduleMode::Failover)
                .unwrap()
                .is_none()
        );
        for invalid in [json!(true), json!(""), json!(null)] {
            assert!(parse_path_mode(Some(&invalid)).is_err());
        }
        let config = json!({"source":"172.29.1.1","destination":"172.29.1.2",
            "source_port":20000,"destination_port":8080,
            "capacity_bps":[1500000,1500000],"latency_us":[10000,10000]});
        assert_eq!(
            parse_aggregate(Some(&config), ScheduleMode::Aggregate)
                .unwrap()
                .unwrap()
                .flow
                .protocol,
            6
        );
        assert!(parse_aggregate(Some(&config), ScheduleMode::FlowBalance).is_err());
        let mut bad_config = config.clone();
        bad_config["latency_us"] = json!([100]);
        assert!(parse_aggregate(Some(&bad_config), ScheduleMode::Aggregate).is_err());
        bad_config = config;
        bad_config["source_port"] = json!(65536);
        assert!(parse_aggregate(Some(&bad_config), ScheduleMode::Aggregate).is_err());
    }
    #[test]
    fn fixed_ids_commands_and_body_sizes_are_bounded() {
        assert!(decode::<16>(&"ab".repeat(16)).is_ok());
        for h in ["AB".repeat(16), "ff".repeat(17), "zz".repeat(16)] {
            assert!(decode::<16>(&h).is_err());
        }
        assert!(keys(&json!({"op":"status","extra":1}), &["op"]).is_err());
        assert!(body(&json!({"body":"f"})).is_err());
        assert!(body(&json!({"body":"ab".repeat(626)})).is_err());
    }
    // Re-sign the live UDP4 adjacency for the other transports to exercise the status
    // JSON contract without setting up native carriers.
    fn seed_status_links(lab: &mut crate::autonomy::tests::Lab, wall: u64, now: u64) {
        use bee_core::{
            topology::{Body, Record},
            transport::TransportKind::*,
        };
        let [peer, local] = lab.nodes.as_mut_slice() else {
            unreachable!("two-node status lab");
        };
        let enrollment = local.enrollment.as_mut().unwrap();
        let topology = &mut enrollment.autonomy.topology;
        for record in topology.records(wall, now) {
            if !matches!(
                record.body,
                Body::Link {
                    transport: Udp4,
                    up: true,
                    ..
                }
            ) {
                continue;
            }
            let signer = if record.id() == peer.id() {
                &peer.identity
            } else {
                &local.identity
            };
            for kind in [Udp6, Tcp4, Tcp6] {
                let mut body = record.body.clone();
                let Body::Link { transport, .. } = &mut body else {
                    unreachable!("selected an up link");
                };
                *transport = kind;
                let link = Record::sign(
                    body,
                    signer,
                    record.network,
                    record.sequence,
                    wall,
                    wall + 20,
                )
                .unwrap();
                topology
                    .insert(link, &enrollment.members, wall, now)
                    .unwrap();
            }
        }
    }

    #[test]
    fn status_diagnostics_report_only_real_neighbors_and_emit_nothing() {
        let mut lab = crate::autonomy::tests::Lab::new(2);
        // Before any handshake nothing may be reported as a ready Neighbor, Hop epoch or Path.
        assert_eq!(
            diagnostics(&lab.nodes[0], 0).unwrap()["neighbors"],
            json!([])
        );
        let view = diagnostics(&lab.nodes[1], 0).unwrap();
        // A configured bootstrap is known, not yet authenticated or return-validated.
        let seeded = view["neighbors"].as_array().unwrap();
        assert_eq!(seeded.len(), 1);
        assert_eq!(seeded[0]["hop_epoch_installed"], json!(false));
        assert_eq!(seeded[0]["live_validated_tuples"], json!(0));
        assert_eq!(view["tcp_carriers"], json!(0));
        assert_eq!(view["resources"]["hop_epochs"], json!(0));
        assert_eq!(view["resources"]["paths"], json!(0));
        lab.pump(0, 5000);
        seed_status_links(&mut lab, 1005, 5000);
        let remote = lab.nodes[0].id();
        lab.nodes[1].peer_names.insert(remote, "work".to_owned());
        assert!(
            peer_status(&lab.nodes[1], 5000)
                .contains(&json!({"node": hex(&remote), "name": "work"}))
        );
        let node = &lab.nodes[1];
        let sent = (
            node.stats.udp_sent_frames,
            node.stats.tcp_sent_frames,
            node.stats.stun_requests,
        );
        let (members, paths, sessions) = (
            node.trust.members.len(),
            node.path_runtime.paths.path_count(),
            node.session_count(),
        );
        let view = diagnostics(node, 5000).unwrap();
        let topology = topology_view(node, 1005, 5000).unwrap();
        let mut peers = [hex(&lab.nodes[0].id()), hex(&node.id())];
        peers.sort();
        assert_eq!(
            topology["links"],
            json!(["udp4", "udp6", "tcp4", "tcp6"].map(|transport| {
                json!({"a": peers[0], "b": peers[1], "transport": transport})
            }))
        );
        assert_eq!(
            node.stats.udp_sent_frames, sent.0,
            "a status read must not send"
        );
        assert_eq!(node.stats.tcp_sent_frames, sent.1);
        assert_eq!(node.stats.stun_requests, sent.2);
        assert_eq!(node.trust.members.len(), members);
        assert_eq!(node.path_runtime.paths.path_count(), paths);
        assert_eq!(node.session_count(), sessions);
        assert_eq!(view["bind"], json!(node.addresses().unwrap()));
        let reported = view["neighbors"].as_array().unwrap();
        assert_eq!(
            reported
                .iter()
                .map(|n| n["peer"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>(),
            node.transports
                .neighbors
                .keys()
                .map(|id| hex(id))
                .collect::<Vec<_>>()
        );
        for (reported, (peer, neighbor)) in reported.iter().zip(&node.transports.neighbors) {
            assert_eq!(
                reported["hop_epoch_installed"],
                json!(node.neighbor_epoch(*peer).is_some())
            );
            assert_eq!(
                reported["live_validated_tuples"],
                json!(
                    neighbor
                        .validated
                        .values()
                        .filter(|until| **until > 5000)
                        .count()
                )
            );
        }
        assert!(
            reported
                .iter()
                .any(|n| n["hop_epoch_installed"] == json!(true))
        );
        assert!(
            reported
                .iter()
                .any(|n| n["live_validated_tuples"].as_u64().unwrap() > 0)
        );
    }
    #[test]
    fn exposure_rejects_lab_public_and_mismatched_native_context_before_io() {
        use bee_core::service::exposure::Lease;
        let mut nodes = crate::experiment::setup_hop(2, &[], false).unwrap();
        let plan = super::super::exposure::Plan {
            object: [1; 32],
            lease: Lease {
                id: [2; 16],
                service: [3; 16],
                listen: "192.0.2.1:49001".parse().unwrap(),
                sources: vec![],
                connection_limit: 1,
                rate: 1024,
                policy_head: [4; 32],
                public_bind: true,
            },
            backends: vec!["127.0.0.1:49002".parse().unwrap()],
            deadline: 1000,
            expires: 1000,
        };
        assert!(matches!(
            exposure_proxy(&nodes[0], &plan),
            Err(Error::Invalid(
                "SERVICE_EXPOSURE_REAL_NETWORK_PERMIT_REQUIRED"
            ))
        ));
        let unrelated = crate::permit::tests::with_synthetic_native(&mut nodes[1], &[], |node| {
            node.native_io.native.as_ref().unwrap().clone()
        });
        nodes[0].native_io.native = Some(unrelated);
        assert!(matches!(
            exposure_proxy(&nodes[0], &plan),
            Err(Error::Invalid("EXPOSURE_NATIVE_CONTEXT_MISMATCH"))
        ));
        nodes[0].native_io.native = None;
        crate::permit::tests::with_synthetic_native(&mut nodes[0], &[], |node| {
            let network = node.trust.network;
            node.trust.network = [0; 6];
            assert!(matches!(
                exposure_proxy(node, &plan),
                Err(Error::Invalid("EXPOSURE_NATIVE_CONTEXT_MISMATCH"))
            ));
            node.trust.network = network;
            node.native_io.native.as_ref().unwrap().close();
            assert!(matches!(
                exposure_proxy(node, &plan),
                Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::PermissionDenied
            ));
        });
    }
    struct Dir(PathBuf);
    impl Dir {
        fn new() -> Self {
            let n = u64::from_be_bytes(bee_core::random().unwrap());
            let name = format!("m-{n:x}");
            let path = std::env::temp_dir().join(name);
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .unwrap();
            Self(path)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn write_protected(path: &Path, bytes: &[u8]) {
        std::fs::write(path, bytes).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[test]
    fn protected_rejects_fifo_without_writer_and_keeps_regular_file_readable() {
        let dir = Dir::new();
        std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o700)).unwrap();
        let file = dir.0.join("ticket");
        write_protected(&file, b"protected test data");
        assert_eq!(
            protected(&file, TICKET_LEN).unwrap(),
            b"protected test data"
        );
        let fifo = dir.0.join("fifo");
        let name = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: name is a live NUL-terminated path inside the test-owned directory.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        std::fs::set_permissions(&fifo, std::fs::Permissions::from_mode(0o600)).unwrap();
        let started = Instant::now();
        assert!(matches!(
            protected(&fifo, TICKET_LEN),
            Err(Error::Invalid("UNSAFE_SERVICE_CONFIG_FILE"))
        ));
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(
            protected(&file, TICKET_LEN).unwrap(),
            b"protected test data"
        );
    }
    fn member_peering_fixture(dir: &Dir) -> (Value, Value) {
        let local = identity::create(&dir.0.join("node.id")).unwrap();
        let root = Identity::generate().unwrap();
        let remote_root = Identity::generate().unwrap();
        let remote_gateway = Identity::generate().unwrap();
        let now = wall().unwrap();
        let ticket = Ticket::sign(
            TicketClaims {
                network: [7; 6],
                subject: local.public(),
                revision: 1,
                not_before: now.saturating_sub(1),
                expires: now + 600,
                data: true,
                relay: true,
                revoked: false,
            },
            &root,
        )
        .unwrap();
        write_protected(&dir.0.join("node.ticket"), &ticket.encode().unwrap());
        let config = json!({
            "identity_file": dir.0.join("node.id"), "ticket_file": dir.0.join("node.ticket"),
            "roots": [hex(&root.public())], "state_dir": dir.0,
            "bind": ["127.0.0.1:0"], "bootstraps": [], "initialize": true,
            "control_socket": dir.0.join("control.sock"),
            "management": {"state_file": dir.0.join("management.state"),
                "root": hex(&root.public()), "epoch": 1, "realm": hex(&[1; 16])},
        });
        let mapping = json!({
            "local_gateway": hex(&local.id()), "remote_gateway": hex(&remote_gateway.id()),
            "remote_network": hex(&[8; 6]), "remote_authority": hex(&remote_root.public()),
            "endpoints": ["127.0.0.2:51820"],
            "export_prefixes": ["10.2.0.0/24"], "import_prefixes": ["10.1.0.0/24"],
        });
        (config, mapping)
    }

    fn write_member_peering_fixture(dir: &Dir, config: &Value) -> PathBuf {
        let path = dir.0.join("member.toml");
        write_protected(&path, toml_edit::ser::to_string(config).unwrap().as_bytes());
        path
    }

    fn userspace_peering_status(dir: &Dir, config: &Value) -> Value {
        let path = write_member_peering_fixture(dir, config);
        let socket = dir.0.join("control.sock");
        crate::runtime::handle().block_on(async {
            use tokio::signal::unix::{SignalKind, signal};
            let signals = Signals {
                interrupt: signal(SignalKind::interrupt()).unwrap(),
                terminate: signal(SignalKind::terminate()).unwrap(),
            };
            let client = async {
                while !socket.exists() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                let status = super::super::control::client(&socket, r#"{"op":"status"}"#)
                    .await
                    .unwrap();
                let typed = super::super::control::client(
                    &socket,
                    r#"{"v":1,"id":"peering","method":"node.status","params":{}}"#,
                )
                .await
                .unwrap();
                assert_eq!(typed["result"]["peering"], status["peering"]);
                assert_eq!(typed["result"]["peers"], status["peers"]);
                // 两次查询之间计数可变，检查公开字段和类型。
                let resources = &typed["result"]["resources"];
                for key in status["diagnostics"]["resources"]
                    .as_object()
                    .unwrap()
                    .keys()
                {
                    assert!(resources[key].is_u64(), "{key}");
                }
                super::super::control::client(&socket, r#"{"op":"stop"}"#)
                    .await
                    .unwrap();
                status
            };
            let (daemon, status) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(serve(&path, None, signals, Mode::Userspace), client)
            })
            .await
            .unwrap();
            daemon.unwrap();
            status
        })
    }

    #[test]
    fn userspace_start_without_peering_keeps_the_peering_store_absent() {
        let dir = Dir::new();
        let (mut config, _) = member_peering_fixture(&dir);
        config["peers"] = json!({"01".repeat(32): "work"});
        let status = userspace_peering_status(&dir, &config);
        assert_eq!(status["peering"], json!({"configured":false,"mappings":[]}));
        assert_eq!(status["members"], 1);
        assert!(!dir.0.join("service").read_dir().unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .as_encoded_bytes()
                .starts_with(b"peering-")
        }));
    }

    #[test]
    fn userspace_start_configures_gateway_from_enrollment_and_private_service_state() {
        let dir = Dir::new();
        let (mut config, mut mapping) = member_peering_fixture(&dir);
        let remote_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        remote_udp
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        mapping["endpoints"] = json!([remote_udp.local_addr().unwrap()]);
        let local_gateway = decode(mapping["local_gateway"].as_str().unwrap()).unwrap();
        let remote_gateway = decode(mapping["remote_gateway"].as_str().unwrap()).unwrap();
        let local_root = decode(config["roots"][0].as_str().unwrap()).unwrap();
        let peer_trust = bee_core::peering::PeeringTrust::new(
            ([8; 6], remote_gateway),
            ([7; 6], local_gateway),
            local_root,
        )
        .unwrap();
        let context = peer_trust.context();
        let remote_authority = mapping["remote_authority"].as_str().unwrap().to_owned();
        config["peering"] = json!([mapping]);
        let status = userspace_peering_status(&dir, &config);
        let entry = &status["peering"]["mappings"][0];
        assert_eq!(entry["role"], "gateway");
        assert_eq!(entry["context"], hex(&context.bytes()));
        assert_eq!(entry["handshake"], "handshaking");
        assert_eq!(entry.get("last_rejection"), Some(&Value::Null));
        assert_eq!(
            entry["control"],
            json!({
                "sessions_established":0,"continuous_rekeys":0,"keepalive_sent":0,"keepalive_acked":0
            })
        );
        assert_eq!(
            entry["traffic"],
            json!({
                "tx_frames":0,"tx_bytes":0,"rx_frames":0,"rx_bytes":0,
                "tx_packets":0,"tx_fragmented_packets":0,"rx_packets":0,"rx_reassembled_packets":0
            })
        );
        let lock = format!("peering-1-{}{remote_authority}.lock", hex(&context.bytes()));
        assert!(dir.0.join("service").join(&lock).is_file());
        assert!(!dir.0.join(lock).exists());
        let mut datagram = [0; bee_wire::envelope::UDP_MAX];
        let length = remote_udp.recv(&mut datagram).unwrap();
        let signal = peer_trust
            .decode_control(&datagram[..length], None, wall().unwrap())
            .unwrap();
        assert!(matches!(
            signal.payload(),
            bee_core::control::Payload::Signal { step: 1, .. }
        ));
        assert_eq!(
            signal.ticket().encode().unwrap(),
            protected(&dir.0.join("node.ticket"), TICKET_LEN).unwrap()
        );
    }

    #[test]
    fn userspace_start_keeps_member_mapping_without_opening_a_peering_session() {
        let dir = Dir::new();
        let (mut config, mut mapping) = member_peering_fixture(&dir);
        mapping["local_gateway"] = json!(hex(&Identity::generate().unwrap().id()));
        let fields = mapping.as_object_mut().unwrap();
        fields.remove("endpoints");
        fields.remove("remote_authority");
        config["peering"] = json!([mapping]);
        let status = userspace_peering_status(&dir, &config);
        let entry = &status["peering"]["mappings"][0];
        assert_eq!(entry["role"], "member");
        assert_eq!(
            entry["local_gateway"],
            config["peering"][0]["local_gateway"]
        );
        assert_eq!(entry["handshake"], "not_applicable");
        assert_eq!(entry.get("last_rejection"), Some(&Value::Null));
        assert_eq!(entry.get("traffic"), Some(&Value::Null));
    }

    #[test]
    fn contradictory_peering_and_userspace_tun_options_fail_before_start() {
        let dir = Dir::new();
        let (mut config, mut mapping) = member_peering_fixture(&dir);
        let valid = mapping.clone();
        mapping["import_prefixes"] = mapping["export_prefixes"].clone();
        config["peering"] = json!([mapping]);
        let path = write_member_peering_fixture(&dir, &config);
        let error = run(&path, None, Mode::Userspace).unwrap_err().to_string();
        assert!(
            error.contains("PEERING_PREFIX_INVALID_OR_OVERLAPPING"),
            "{error}"
        );
        config["peering"] = json!([valid]);
        config["guest_bind"] = json!("127.0.0.1:0");
        let path = write_member_peering_fixture(&dir, &config);
        let error = run(&path, None, Mode::Userspace).unwrap_err().to_string();
        assert!(error.contains("GUEST_HOST_REQUIRES_HOST_MODE"), "{error}");
        config.as_object_mut().unwrap().remove("guest_bind");
        config["routing"] = json!({"publish":[{
            "prefix":"192.0.2.0/24", "group":"lan", "mode":"exclusive", "masquerade":true,
        }]});
        let path = write_member_peering_fixture(&dir, &config);
        let error = run(&path, None, Mode::Userspace).unwrap_err().to_string();
        assert!(error.contains("GATEWAY_REQUIRES_HOST_MODE"), "{error}");
        assert!(!dir.0.join("member.sequence").exists());
        assert!(!dir.0.join("control.sock").exists());
    }

    /// No pins and no permit both fail closed before any durable or OS resource exists. Only file
    /// metadata, JSON parsing and the permit loader run here: no namespace, capability or socket.
    #[test]
    fn a_missing_native_permit_fails_before_any_member_artifact() {
        let dir = Dir::new();
        let local = identity::create(&dir.0.join("node.id")).unwrap();
        let authority = Identity::generate().unwrap();
        let now = wall().unwrap();
        let ticket = Ticket::sign(
            TicketClaims {
                network: [7; 6],
                subject: local.public(),
                revision: 1,
                not_before: now.saturating_sub(1),
                expires: now.saturating_add(3599),
                relay: true,
                data: true,
                revoked: false,
            },
            &authority,
        )
        .unwrap();
        write_protected(&dir.0.join("node.ticket"), &ticket.encode().unwrap());
        let state = dir.0.join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let config = json!({
            "identity_file": dir.0.join("node.id"),
            "ticket_file": dir.0.join("node.ticket"),
            "roots": [hex(&authority.public())],
            "state_dir": state,
            "bind": ["127.0.0.1:0"],
            "bootstraps": [],
            "initialize": true,
            "control_socket": dir.0.join("control.sock"),
            "management": {
                "state_file": state.join("management.state"),
                "root": hex(&authority.public()), "epoch": 1, "realm": hex(&[1; 16]),
            },
        });
        write_protected(
            &dir.0.join("member.toml"),
            toml_edit::ser::to_string(&config).unwrap().as_bytes(),
        );
        // A declared permit path always produces one verified permit or an error, so a missing
        // file is a refusal and never a silent fall back to the direct policy.
        let error = run(
            &dir.0.join("member.toml"),
            Some(&dir.0.join("missing.permit")),
            Mode::Userspace,
        )
        .expect_err("native entry without a usable permit must fail");
        assert!(
            matches!(&error, Error::Invalid("NATIVE_FILE_OPEN")),
            "unexpected permit error {error}"
        );
        // Neither the durable member journal nor the service plane directory was created.
        assert!(!state.join("member.sequence").exists());
        assert!(!state.join("member.sequence.auth").exists());
        assert!(!state.join("service").exists());
    }

    /// 普通入口的 `initialize=false` 是恢复语义：成员日志、授权 floor 与 Service 必需的成对文件
    /// 都只读既有文件，五类缺失均只拒绝且不造序号日志、不补 floor、不预留序号；真实 daemon 重启
    /// 由集成脚本覆盖。只判定必需文件缺失，不声称整套恢复原子性。
    #[test]
    fn restore_entry_never_creates_member_state_or_service_pair() {
        let dir = Dir::new();
        let local = identity::create(&dir.0.join("node.id")).unwrap();
        let authority = Identity::generate().unwrap();
        let now = wall().unwrap();
        let ticket = Ticket::sign(
            TicketClaims {
                network: [7; 6],
                subject: local.public(),
                revision: 1,
                not_before: now.saturating_sub(1),
                expires: now.saturating_add(3599),
                relay: true,
                data: true,
                revoked: false,
            },
            &authority,
        )
        .unwrap();
        write_protected(&dir.0.join("node.ticket"), &ticket.encode().unwrap());
        let state = dir.0.join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let management = crate::management::Config {
            state_file: dir.0.join("management.state"),
            governance_public: authority.public(),
            epoch: 1,
            realm: [1; 16],
            initialize: true,
        };
        let config = json!({
            "identity_file": dir.0.join("node.id"),
            "ticket_file": dir.0.join("node.ticket"),
            "roots": [hex(&authority.public())],
            "state_dir": state,
            "bind": ["127.0.0.1:0"],
            "bootstraps": [],
            "initialize": false,
            "control_socket": dir.0.join("control.sock"),
            "management": {"state_file": management.state_file,
                "root": hex(&authority.public()), "epoch": 1, "realm": hex(&[1; 16])},
        });
        let path = dir.0.join("member.toml");
        write_protected(
            &path,
            toml_edit::ser::to_string(&config).unwrap().as_bytes(),
        );
        let sequence = state.join("member.sequence");
        let authorization = state.join("member.sequence.auth");
        let service = state.join("service");

        // 一、空目录：缺成员序号日志，先于授权 floor 与 Service 检查拒绝。
        assert!(matches!(
            run(&path, None, Mode::Userspace),
            Err(Error::Invalid("SEQUENCE_JOURNAL_REQUIRED"))
        ));
        assert_eq!(std::fs::read_dir(&state).unwrap().count(), 0);

        // 二、只有 pristine 序号日志：仍需拒绝，且不补造授权 floor、不预留序号。
        drop(
            crate::journal::Journal::open_member(&sequence, [7; 6], local.id(), true, &management)
                .unwrap(),
        );
        let pristine = std::fs::read(&sequence).unwrap();
        assert!(matches!(
            run(&path, None, Mode::Userspace),
            Err(Error::Invalid("AUTHORIZATION_STORE_REQUIRED"))
        ));
        assert!(!authorization.exists());
        assert_eq!(std::fs::read(&sequence).unwrap(), pristine);
        assert!(!service.exists());

        // 成员状态齐全，分别测试缺少服务目录、序号日志或事实存储时的拒绝。
        // 先用 SDK 新建入口准备一套完整成员状态。
        drop(
            crate::Node::bind_member(
                identity::load(&dir.0.join("node.id")).unwrap(),
                crate::enrollment::Config {
                    ticket,
                    authorities: vec![authority.public()],
                    sequence_file: sequence.clone(),
                    management,
                },
                &["127.0.0.1:0".parse().unwrap()],
                Limits::default(),
                now,
                0,
            )
            .unwrap(),
        );
        let snapshot = std::fs::read(&sequence).unwrap();
        let floor = std::fs::read(&authorization).unwrap();
        // 拒绝必须发生在授权 floor 重写与成员序号预留之前：两份字节都不变。
        let assert_member_state_unchanged = |case: &str| {
            assert_eq!(
                std::fs::read(&sequence).unwrap(),
                snapshot,
                "{case} 时不得预留成员序号"
            );
            assert_eq!(
                std::fs::read(&authorization).unwrap(),
                floor,
                "{case} 时不得重写授权 floor"
            );
        };
        assert!(!service.exists());
        assert!(matches!(
            run(&path, None, Mode::Userspace),
            Err(Error::Invalid("SERVICE_STATE_REQUIRED"))
        ));
        assert_member_state_unchanged("缺 service 目录");
        std::fs::create_dir(&service).unwrap();
        std::fs::set_permissions(&service, std::fs::Permissions::from_mode(0o700)).unwrap();
        for present in ["service.sequence", "service.state"] {
            for name in ["service.sequence", "service.state"] {
                if name == present {
                    write_protected(&service.join(name), b"test-owned service file");
                } else {
                    let _ = std::fs::remove_file(service.join(name));
                }
            }
            assert!(matches!(
                run(&path, None, Mode::Userspace),
                Err(Error::Invalid("SERVICE_STATE_REQUIRED"))
            ));
            assert_member_state_unchanged(&format!("缺 {present}"));
            std::fs::remove_file(service.join(present)).unwrap();
        }
    }

    #[test]
    fn a_tcp_declaration_is_validated_before_any_member_artifact() {
        let dir = Dir::new();
        let path = dir.0.join("member.toml");
        // An empty carrier declaration is well formed, so the next refusal is the missing member
        // configuration itself rather than a carrier error.
        write_protected(&path, b"[tcp]\nlisten = []\ndial = []\n");
        assert!(run(&path, None, Mode::Userspace).is_err());
        assert!(!dir.0.join("member.sequence").exists());
        assert!(!dir.0.join("service").exists());
        // A wildcard listener is refused on its own shape, before any member state exists.
        write_protected(&path, b"[tcp]\nlisten = [\"0.0.0.0:49001\"]\ndial = []\n");
        assert!(run(&path, None, Mode::Userspace).is_err());
        assert!(!dir.0.join("member.sequence").exists());
    }
    #[test]
    fn invalid_connectivity_fails_before_member_artifacts() {
        let dir = Dir::new();
        let path = dir.0.join("member.toml");
        for (bytes, field) in [
            (
                &b"[connectivity]\nunknown = true\n"[..],
                "UNKNOWN_MEMBER_CONFIG_FIELD: $.connectivity.unknown",
            ),
            (
                &b"[connectivity]\nstun = [{socket = \"private value\", server = \"127.0.0.1:3478\"}]\n"[..],
                "$.connectivity.stun[0].socket",
            ),
        ] {
            write_protected(&path, bytes);
            let error = run(&path, None, Mode::Userspace).unwrap_err().to_string();
            assert!(error.ends_with(field), "{error}");
            assert!(!error.contains("private value"));
            assert!(!dir.0.join("member.sequence").exists());
            assert!(!dir.0.join("service").exists());
        }
    }

    #[cfg(feature = "connectivity-dht")]
    #[test]
    fn dht_diagnostics_accept_mode_and_seed_ids_before_reporting_invalid_fields() {
        let dir = Dir::new();
        let path = dir.0.join("member.toml");
        let seed_id = "11".repeat(32);
        for (invalid, expected) in [
            (
                "read_only = 'private value'",
                "BAD_SERVICE_CONFIG_OR_COMMAND: $.connectivity.dht.read_only",
            ),
            (
                "zzz_unknown = true",
                "UNKNOWN_MEMBER_CONFIG_FIELD: $.connectivity.dht.zzz_unknown",
            ),
        ] {
            let config = format!(
                "[connectivity.dht]\nmode = 'lookup'\nseed_ids = ['{seed_id}']\nsecret_file = '/tmp/discovery'\nseeds_file = '/tmp/seeds'\nbootstrap = []\n{invalid}\n"
            );
            write_protected(&path, config.as_bytes());
            let error = run(&path, None, Mode::Userspace).unwrap_err().to_string();
            assert!(error.ends_with(expected), "{error}");
            assert!(!error.contains("private value"), "{error}");
            assert!(!dir.0.join("member.sequence").exists());
            assert!(!dir.0.join("service").exists());
        }
    }

    #[test]
    fn malformed_member_config_precedes_control_socket_and_state_creation() {
        let dir = Dir::new();
        std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o700)).unwrap();
        let identity_path = dir.0.join("node.id");
        let local = identity::create(&identity_path).unwrap();
        let authority = Identity::generate().unwrap();
        let initial = wall().unwrap();
        let ticket = Ticket::sign(
            TicketClaims {
                network: [7; 6],
                subject: local.public(),
                revision: 1,
                not_before: initial.saturating_sub(1),
                expires: initial.saturating_add(3599),
                relay: true,
                data: true,
                revoked: false,
            },
            &authority,
        )
        .unwrap();
        let ticket_path = dir.0.join("node.ticket");
        write_protected(&ticket_path, &ticket.encode().unwrap());
        let peer = Identity::generate().unwrap();
        let peer_ticket = Ticket::sign(
            TicketClaims {
                subject: peer.public(),
                ..ticket.claims.clone()
            },
            &authority,
        )
        .unwrap();
        let peer_ticket_path = dir.0.join("peer.ticket");
        write_protected(&peer_ticket_path, &peer_ticket.encode().unwrap());
        let state = dir.0.join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let control_socket = dir.0.join("member.sock");
        let config_path = dir.0.join("member.toml");
        let config = json!({
            "identity_file": identity_path,
            "ticket_file": ticket_path,
            "roots": [hex(&authority.public())],
            "state_dir": state,
            "bind": ["127.0.0.1:0"],
            "bootstraps": [],
            "initialize": true,
            "control_socket": control_socket,
            "management": {
                "state_file": state.join("management.state"),
                "root": hex(&authority.public()), "epoch": 1, "realm": hex(&[1; 16]),
            },
        });
        #[cfg(feature = "connectivity-dht")]
        let config = {
            let mut config = config;
            // 路径格式合法。配置被拒绝时不得尝试获取发现密钥的锁。
            config["connectivity"] = json!({"dht": {
                "secret_file": dir.0.join("discovery"), "bootstrap": ["127.0.0.1:6881"],
            }});
            config
        };
        for (key, value, field) in [
            // Removed legacy keys are rejected rather than selecting an unmanaged mode.
            (
                "scope",
                json!("private invalid scope"),
                "UNKNOWN_MEMBER_CONFIG_FIELD: $.scope",
            ),
            (
                // One more than the largest declared bind set, so the count rule is the refusal.
                "bind",
                json!([
                    "127.0.0.1:0",
                    "[::1]:0",
                    "127.0.0.2:0",
                    "127.0.0.3:0",
                    "127.0.0.4:0",
                ]),
                "$.bind",
            ),
            #[cfg(feature = "otel")]
            (
                "statistics",
                json!({"mode":"otel", "endpoint":"https://127.0.0.1:4318"}),
                "OTEL_BAD_ENDPOINT: $.statistics.endpoint",
            ),
            ("bootstraps", json!({}), "$.bootstraps"),
            (
                "bootstraps",
                json!([{"ticket_file": ticket_path, "endpoints": ["private invalid endpoint"]}]),
                "$.bootstraps[0].endpoints[0]",
            ),
            (
                "bootstraps",
                json!([{"ticket_file": peer_ticket_path, "endpoints": [
                    "127.0.0.1:40001", "127.0.0.1:40002", "127.0.0.1:40003",
                    "127.0.0.1:40004", "127.0.0.1:40005",
                ]}]),
                "$.bootstraps[0].endpoints",
            ),
            (
                "bootstraps",
                json!([{"ticket_file": peer_ticket_path, "endpoints": ["127.0.0.1:0"]}]),
                "BAD_OR_DUPLICATE_ENDPOINT: $.bootstraps[0].endpoints[0]",
            ),
            (
                "bootstraps",
                json!([{"ticket_file": ticket_path, "endpoints": ["127.0.0.1:40001"]}]),
                "SELF_BOOTSTRAP_TICKET: $.bootstraps[0].ticket_file",
            ),
            (
                "bootstraps",
                json!([
                    {"ticket_file": peer_ticket_path, "endpoints": ["127.0.0.1:40001"]},
                    {"ticket_file": peer_ticket_path, "endpoints": ["127.0.0.1:40002"]},
                ]),
                "BOOTSTRAP_ALREADY_CONFIGURED: $.bootstraps[1].ticket_file",
            ),
            (
                "bind",
                json!(["127.0.0.1:47817", "127.0.0.1:47817"]),
                "BAD_BIND_ADDRESSES: $.bind[1]",
            ),
            (
                "guest_bind",
                json!("private invalid address"),
                "$.guest_bind",
            ),
        ] {
            let mut invalid = config.clone();
            invalid[key] = value;
            write_protected(
                &config_path,
                toml_edit::ser::to_string(&invalid).unwrap().as_bytes(),
            );
            let error = run(&config_path, None, Mode::Userspace)
                .unwrap_err()
                .to_string();
            assert!(error.ends_with(field), "{key}: {error}");
            assert!(!error.contains("private invalid"));
            assert!(!control_socket.exists());
            assert_eq!(std::fs::read_dir(&state).unwrap().count(), 0);
            // 用同名文件区分「从未尝试绑定」和「绑定后清理」。
            write_protected(&control_socket, b"do not replace");
            let error = run(&config_path, None, Mode::Userspace)
                .unwrap_err()
                .to_string();
            assert!(error.ends_with(field), "{key}: {error}");
            assert_eq!(std::fs::read(&control_socket).unwrap(), b"do not replace");
            assert_eq!(std::fs::read_dir(&state).unwrap().count(), 0);
            std::fs::remove_file(&control_socket).unwrap();
            #[cfg(feature = "connectivity-dht")]
            assert!(!dir.0.join("discovery.lock").exists());
        }
        let mut invalid = config;
        invalid["bind"] = json!(["0.0.0.0:0"]);
        write_protected(
            &config_path,
            toml_edit::ser::to_string(&invalid).unwrap().as_bytes(),
        );
        let error = run(&config_path, None, Mode::Userspace)
            .unwrap_err()
            .to_string();
        // A wildcard is not a unicast bind, even without a loopback restriction.
        assert!(error.ends_with("BAD_BIND_ADDRESSES: $.bind[0]"), "{error}");
        assert!(!control_socket.exists());
        assert_eq!(std::fs::read_dir(&state).unwrap().count(), 0);

        // The permit-less guest control plane stays on loopback, so a wildcard and an ordinary
        // off-host unicast address are both refused at their own configuration location.
        for guest in ["0.0.0.0:40001", "192.0.2.10:40001"] {
            invalid["bind"] = json!(["127.0.0.1:0"]);
            invalid["guest_bind"] = json!(guest);
            write_protected(
                &config_path,
                toml_edit::ser::to_string(&invalid).unwrap().as_bytes(),
            );
            let error = run(&config_path, None, Mode::Userspace)
                .unwrap_err()
                .to_string();
            assert!(
                error.ends_with("GUEST_HOST_REQUIRES_HOST_MODE: $.guest_bind"),
                "{error}"
            );
            assert!(!control_socket.exists());
            assert_eq!(std::fs::read_dir(&state).unwrap().count(), 0);
        }
    }

    #[test]
    fn a_revalidated_allow_head_renews_the_same_pinned_backend() {
        use std::{io::Write, net::TcpStream};
        let backend = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = backend.local_addr().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let proxy = super::super::tcp::Proxy::start(listener, super::super::tcp::Limits::default())
            .unwrap();
        let plan = super::super::proxy::Plan {
            listen: address,
            backends: vec![target],
            policy_head: Some([1; 32]),
        };
        proxy
            .authorize(
                plan.backends.clone(),
                Instant::now() + Duration::from_secs(3),
            )
            .unwrap();
        let mut client = TcpStream::connect(address).unwrap();
        client.write_all(b"before").unwrap();
        for _ in 0..100 {
            if proxy.stats().backend_selections == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(proxy.stats().backends[0].selected, 1);
        proxy.pause();
        let mut managed = ManagedProxy {
            family6: false,
            proxy,
            plan: plan.clone(),
        };
        let mut refreshed = plan;
        refreshed.policy_head = Some([2; 32]);
        managed.apply(refreshed.clone(), Instant::now() + Duration::from_secs(3));
        assert_eq!(managed.plan, refreshed);
        assert_eq!(
            managed.proxy.stats().backends[0].selected,
            1,
            "renew must not replace the backend generation"
        );
        assert_eq!(managed.proxy.stats().active, 1);
    }

    #[test]
    fn rejected_reauthorization_cannot_renew_the_old_backend_table() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = super::super::tcp::Proxy::start(listener, super::super::tcp::Limits::default())
            .unwrap();
        let backend = "127.0.0.1:23456".parse().unwrap();
        let plan = super::super::proxy::Plan {
            listen: "198.18.1.1:8443".parse().unwrap(),
            backends: vec![backend],
            policy_head: None,
        };
        proxy
            .authorize(
                plan.backends.clone(),
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
        let mut managed = ManagedProxy {
            family6: false,
            proxy,
            plan: plan.clone(),
        };
        let mut rejected = plan.clone();
        rejected.backends = vec!["0.0.0.0:23456".parse().unwrap()];
        managed.apply(rejected.clone(), Instant::now() + Duration::from_secs(2));
        assert_eq!(managed.plan, plan);
        assert!(managed.proxy.stats().backends.is_empty());
        managed.apply(rejected, Instant::now() + Duration::from_secs(2));
        assert!(managed.proxy.stats().backends.is_empty());
    }
    /// A real loopback UDP responder, not a NAT: only the existing `(socket, local, server)`
    /// pending may claim the answer, and no member state may change around it.
    #[cfg(feature = "connectivity-dht")]
    #[test]
    fn seeds_refresh_control_rejects_extra_fields_and_disabled_discovery() {
        let mut lab = crate::autonomy::tests::Lab::new(1);
        let node = &mut lab.nodes[0];
        let extra = serde_json::json!({"op":"dht_seeds_refresh","seeds":[]});
        assert!(super::dht_seeds_refresh_command(node, &extra).is_err());
        let valid = serde_json::json!({"op":"dht_seeds_refresh"});
        assert!(matches!(
            super::dht_seeds_refresh_command(node, &valid),
            Err(bee_core::Error::Invalid("DISCOVERY_DISABLED"))
        ));
    }

    #[test]
    fn stun_command_reports_local_observations_without_member_state() {
        use bee_wire::stun as wire_stun;
        use std::{io::ErrorKind, net::UdpSocket, thread};
        let mut lab = crate::autonomy::tests::Lab::new(1);
        let node = &mut lab.nodes[0];
        let local = node.addresses().unwrap()[0];
        // No observation exists, and asking does not create one or send anything.
        assert_eq!(
            stun_command(node, &json!({"op":"stun_status"}), 0).unwrap(),
            json!({"event":"stun_status","observations":[]})
        );
        assert_eq!(node.stats.stun_requests, 0);
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let address = server.local_addr().unwrap();
        // Exact keys, a real index, a literal address and the socket's own family are required.
        for refused in [
            json!({"op":"stun","socket":0,"server":address.to_string(),"ipv6":false}),
            json!({"op":"stun","socket":2,"server":address.to_string()}),
            json!({"op":"stun","socket":0,"server":"[::1]:3478"}),
            json!({"op":"stun","socket":0,"server":"localhost:3478"}),
            json!({"op":"stun_status","socket":0}),
        ] {
            assert!(stun_command(node, &refused, 0).is_err(), "{refused}");
        }
        assert_eq!(node.stats.stun_requests, 0);
        let (members, neighbors, paths, sessions) = (
            node.trust.members.len(),
            node.transports.neighbors.len(),
            node.path_runtime.paths.path_count(),
            node.session_count(),
        );
        let started = stun_command(
            node,
            &json!({"op":"stun","socket":0,"server":address.to_string()}),
            0,
        )
        .unwrap();
        // The reply names only the real socket and server, never the transaction or a verdict.
        assert_eq!(
            started,
            json!({"event":"stun_started","socket":0,"server":address.to_string()})
        );
        assert_eq!(node.stats.stun_requests, 1);
        // Loopback delivery may trail the completed send, so wait for the real datagram.
        let mut buffer = [0; 64];
        let (length, from) = (0..400)
            .find_map(|_| match server.recv_from(&mut buffer) {
                Ok(received) => Some(received),
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                    None
                }
                Err(error) => panic!("{error}"),
            })
            .expect("no request arrived on the loopback responder");
        // The request left the Node's already-bound socket and no other one was opened.
        assert_eq!(length, wire_stun::REQUEST_LEN);
        assert_eq!(from, local);
        assert_eq!(buffer[..2], [0x00, 0x01]);
        assert_eq!(buffer[4..8], wire_stun::MAGIC);
        let transaction: [u8; 12] = buffer[8..20].try_into().unwrap();
        server
            .send_to(&wire_stun::binding_success(&transaction, from), from)
            .unwrap();
        let mut observed = false;
        for _ in 0..400 {
            // Wall 1000 is the lab ticket window; the monotonic clock stays at the request.
            node.poll(1000, 0).unwrap();
            if !node.stun_observations(0).is_empty() {
                observed = true;
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        assert!(observed, "the loopback reply was never delivered");
        let status = stun_command(node, &json!({"op":"stun_status"}), 0).unwrap();
        let observations = status["observations"].as_array().unwrap();
        assert_eq!(observations.len(), 1);
        let entry = observations[0].as_object().unwrap();
        // Exactly the local facts recorded from the received tuple, and no copied transaction id.
        assert_eq!(entry.len(), 6);
        assert_eq!(entry["socket"], json!(0));
        assert_eq!(entry["local_addr"], json!(local.to_string()));
        assert_eq!(entry["server"], json!(address.to_string()));
        assert_eq!(entry["external_addr"], json!(from.to_string()));
        assert_eq!(entry["observed_at"], json!(0));
        assert!(entry["expires_at"].as_u64().unwrap() > 0);
        // 首次采集只记录出口。休眠后墙钟前进，短时间内的多次变化合并。
        let mut changes = network::Changes::default();
        assert!(!changes.poll(true, 1000, 0));
        assert!(!changes.poll(false, 1001, 1000));
        assert!(changes.poll(false, 1032, 2000));
        let mut config = connectivity::Config::default();
        config.set_stun(vec![(0, address)]);
        config.network_changed(node);
        assert!(node.stun_observations(2000).is_empty());
        assert!(!changes.poll(true, 1033, 3000));
        assert!(!changes.poll(true, 1034, 4000));
        assert!(changes.poll(false, 1037, 7000));
        assert!(!changes.poll(false, 1042, 12000));
        // Reading and observing stay outside membership, Neighbors, routes, paths and business.
        assert_eq!(
            (
                node.trust.members.len(),
                node.transports.neighbors.len(),
                node.path_runtime.paths.path_count(),
                node.session_count()
            ),
            (members, neighbors, paths, sessions)
        );
        assert!(node.transports.neighbors.is_empty() && node.path_runtime.routes.is_empty());
        assert_eq!(
            (
                node.stats.sent_data,
                node.stats.wire_sent_data,
                node.stats.forwarded,
                node.stats.delivered
            ),
            (0, 0, 0, 0)
        );
    }
    /// The native loop must turn an authenticated Neighbor into a business Session and one direct
    /// Path, and every attempt of either kind stays rate-limited per peer.
    /// More permitted members than one pass may register: the cap must skip peers that are
    /// already registered instead of consuming the budget on them, or the tail starves forever.
    #[test]
    fn intent_registration_reaches_members_beyond_the_per_pass_cap() {
        let mut lab = crate::autonomy::tests::Lab::new(2);
        let peer = lab.nodes[0].id();
        let mut state = EstablishState::default();
        // Pretend the cap is already consumed by this single peer.
        lab.nodes[1].connect_mesh(peer).unwrap();
        assert!(lab.nodes[1].mesh_target_registered(peer));
        let events = establish(&mut lab.nodes[1], 1000, 0, &mut state);
        assert!(
            events
                .iter()
                .all(|event| event["event"] != json!("target_registered")),
            "an already registered peer must not be re-registered: {events:?}"
        );
    }

    /// One unanswered initial probe must not block the peer forever: the native loop has no
    /// controller, so an expired half-open handshake has to be discarded by the loop itself.
    #[test]
    fn native_loop_expires_an_unanswered_initial_handshake() {
        let mut lab = crate::autonomy::tests::Lab::new(2);
        // Establish the real neighbor first, so the session dial below is authorized.
        lab.pump(0, 4_000);
        let peer = lab.nodes[0].id();
        assert!(lab.nodes[1].neighbor_epoch(peer).is_some());
        // Only an end-to-end half-open is this function's business, which is what the loop leaves
        // behind when its session attempt gets no answer.
        let opened = lab.nodes[1].begin_session(peer, 1000, 5_000);
        assert!(opened.is_ok(), "{opened:?}");
        assert_eq!(lab.nodes[1].resources().handshakes, 1);
        // Inside the half-open TTL nothing is discarded.
        assert_eq!(lab.nodes[1].expire_initial_handshakes(5_000), 0);
        assert_eq!(lab.nodes[1].resources().handshakes, 1);
        // Past it the stale entry goes, so a later attempt may start a fresh transcript.
        let expired_at = 5_000 + crate::HALF_OPEN_TTL_MS;
        assert_eq!(lab.nodes[1].expire_initial_handshakes(expired_at), 1);
        assert_eq!(lab.nodes[1].resources().handshakes, 0);
        // The expired dial is one timeout in the fixed-shape registry, and only that one.
        assert_eq!(
            lab.nodes[1]
                .statistics_snapshot(crate::experiment::WALL, expired_at)
                .counters[crate::telemetry::Counter::DialTimeouts as usize],
            1
        );
        assert_eq!(lab.nodes[1].expire_initial_handshakes(expired_at), 0);
    }

    /// A NeighborAuth half-open belongs to discovery, not to this expiry: clearing it here would
    /// fight the retry accounting that is supposed to re-drive it.
    #[test]
    fn native_loop_leaves_neighbor_auth_half_opens_alone() {
        let mut lab = crate::autonomy::tests::Lab::new(2);
        lab.pump(0, 4_000);
        let peer = lab.nodes[0].id();
        let address = lab.nodes[0].addresses().unwrap()[0];
        lab.nodes[1]
            .begin_neighbor_at(peer, address, 1000, 5_000)
            .unwrap();
        let opened = lab.nodes[1].resources().handshakes;
        assert!(opened >= 1);
        assert_eq!(
            lab.nodes[1].expire_initial_handshakes(5_000 + crate::HALF_OPEN_TTL_MS),
            0
        );
        assert_eq!(lab.nodes[1].resources().handshakes, opened);
    }

    /// The native loop must hand reachability to the existing controller rather than install its
    /// own direct-only path: one intent per permitted member, then a controller tick that owns the
    /// session, the planner and path installation.
    #[test]
    fn native_loop_registers_member_intents_and_drives_the_controller() {
        let mut lab = crate::autonomy::tests::Lab::new(2);
        let mut state = EstablishState::default();
        let peer = lab.nodes[0].id();
        // Intent is registered before any topology is known; no Path is created by asking.
        assert!(!lab.nodes[1].mesh_target_registered(peer));
        let first = establish(&mut lab.nodes[1], 1000, 0, &mut state);
        assert!(
            first
                .iter()
                .any(|event| event["event"] == json!("target_registered")),
            "{first:?}"
        );
        assert!(lab.nodes[1].mesh_target_registered(peer));
        assert_eq!(lab.nodes[1].resources().paths, 0);
        assert_eq!(state.retry.get(&peer).copied(), Some(2000));
        // Registration is idempotent and gated for the whole window.
        assert!(
            establish(&mut lab.nodes[1], 1000, 1999, &mut state)
                .iter()
                .all(|event| event["event"] != json!("target_registered"))
        );
        // Once the signed topology is real, the controller completes the session and a path.
        lab.pump(1000, 6_000);
        assert!(lab.nodes[1].mesh_target_registered(peer));
        for now in (6_000..=12_000).step_by(200) {
            establish(&mut lab.nodes[1], 1000, now, &mut state);
            lab.pump(now, now);
        }
        assert!(lab.nodes[1].session_epoch(peer).is_some());
        assert!(lab.nodes[1].resources().paths > 0);
    }

    /// 首次初始化与恢复靠与状态同目录的标记区分；不需要网络、TUN 或 root。
    #[test]
    fn service_first_start_requires_a_marker() {
        let directory = std::env::temp_dir().join(format!(
            "bee-service-first-start-{}-{:x}",
            std::process::id(),
            u64::from_be_bytes(bee_core::random().unwrap())
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let service = directory.join("service");
        let marker = service.join(".first-start");
        // 第一次启动建立 service 目录和标记，同一个标记不会让下一次成为新的初始化。
        assert!(!service.exists());
        let created = first_start_marker(&directory).unwrap().expect("marker");
        assert!(marker.is_file());
        assert_eq!(
            std::fs::metadata(&marker).unwrap().permissions().mode() & 0o077,
            0
        );
        // 返回的 dev/ino 就是刚建的那个文件，回滚只认这一份。
        let metadata = std::fs::metadata(&marker).unwrap();
        assert_eq!(created, (metadata.dev(), metadata.ino()));
        assert!(first_start_marker(&directory).unwrap().is_none());
        // 只删标记会让下一次重新成为首次启动；整份状态一起丢失才是安全的重来方式。
        std::fs::remove_file(&marker).unwrap();
        let recreated = first_start_marker(&directory).unwrap().expect("marker");
        assert!(first_start_marker(&directory).unwrap().is_none());
        // 首次初始化失败时撤掉本次建立的标记：同一个文件被删除，原错误原样返回。
        let error = rollback_first_start(&directory, Some(recreated), Error::Invalid("X"));
        assert!(matches!(error, Error::Invalid("X")));
        assert!(!marker.exists());
        // 标记已被并发者删除重建时保留新标记，只报告而不误删。替换用的文件先与标记同时存在，
        // 这样它的 inode 一定和本次建立的标记不同。
        let created = first_start_marker(&directory).unwrap().expect("marker");
        let replaced = service.join("replaced");
        std::fs::write(&replaced, b"concurrent").unwrap();
        std::fs::remove_file(&marker).unwrap();
        std::fs::rename(&replaced, &marker).unwrap();
        let error = rollback_first_start(&directory, Some(created), Error::Invalid("X"));
        assert!(matches!(error, Error::Invalid("X")));
        assert_eq!(std::fs::read(&marker).unwrap(), b"concurrent");
        // 没有本次建立的标记可撤时不动任何文件。
        let error = rollback_first_start(&directory, None, Error::Invalid("X"));
        assert!(matches!(error, Error::Invalid("X")));
        assert_eq!(std::fs::read(&marker).unwrap(), b"concurrent");
        std::fs::remove_file(&marker).unwrap();
        // 符号链接和其它类型都不是"已经初始化过"的证据，恢复入口保持原来的拒绝。
        let target = directory.join("outside");
        std::fs::write(&target, b"unrelated").unwrap();
        std::os::unix::fs::symlink(&target, &marker).unwrap();
        assert!(matches!(
            first_start_marker(&directory),
            Err(Error::Invalid("UNSAFE_FIRST_START_MARKER"))
        ));
        assert!(matches!(
            first_start(&directory),
            Err(Error::Invalid("MEMBER_RESTORE_REQUIRED"))
        ));
        assert_eq!(std::fs::read(&target).unwrap(), b"unrelated");
        std::fs::remove_file(&marker).unwrap();
        // 同一判定仍然拒绝被放宽权限的 service 目录。
        std::fs::set_permissions(&service, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            first_start_marker(&directory),
            Err(Error::Invalid("UNSAFE_SERVICE_DIRECTORY"))
        ));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// 已经到过 ready 的退出不撤标记，未 ready 的失败仍然撤掉本次建立的标记。
    #[test]
    fn service_first_start_keeps_the_marker_after_ready() {
        let directory = std::env::temp_dir().join(format!(
            "bee-service-first-start-{}-{:x}",
            std::process::id(),
            u64::from_be_bytes(bee_core::random().unwrap())
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let marker = directory.join("service").join(".first-start");
        let created = first_start_marker(&directory).unwrap().expect("marker");
        // 服务已经发出 ready：状态就是初始化过的，撤掉标记会让下一次启动重回初始化模式，
        // 所以只把原错误交还调用方，标记与它记录的 dev/ino 一并保留。
        let error = abandon_first_start(&directory, Some(created), true, Error::Invalid("X"));
        assert!(matches!(error, Error::Invalid("X")));
        assert!(marker.is_file());
        assert!(first_start_marker(&directory).unwrap().is_none());
        // 还没到 ready 就失败时仍然撤掉本次建立的标记，一次性失败不会把后续启动钉在恢复语义上。
        std::fs::remove_file(&marker).unwrap();
        let created = first_start_marker(&directory).unwrap().expect("marker");
        let error = abandon_first_start(&directory, Some(created), false, Error::Invalid("X"));
        assert!(matches!(error, Error::Invalid("X")));
        assert!(!marker.exists());
        std::fs::remove_dir_all(&directory).unwrap();
    }
    #[test]
    fn host_startup_does_not_emit_ready_when_first_route_confirmation_fails() {
        let mut lab = crate::autonomy::tests::Lab::new(2);
        let node = &mut lab.nodes[0];
        let mut events = Vec::new();
        let failure = emit_startup(
            true,
            node,
            |_| Err(Error::Invalid("HOST_ROUTE_CONFLICT")),
            |_, event| {
                events.push(event.to_owned());
                Ok(())
            },
        );
        assert!(matches!(
            failure,
            Err(Error::Invalid("HOST_ROUTE_CONFLICT"))
        ));
        assert!(events.is_empty());
        for (host, result, event) in [
            (true, false, "started"),
            (true, true, "ready"),
            (false, false, "ready"),
        ] {
            assert_eq!(
                emit_startup(
                    host,
                    node,
                    |_| Ok(result),
                    |_, got| {
                        assert_eq!(got, event);
                        Ok(())
                    }
                )
                .unwrap(),
                event == "ready"
            );
        }
    }

    #[test]
    fn guest_device_failure_keeps_first_start_marker_and_reopens_ledger() {
        let directory = Dir::new();
        std::fs::set_permissions(&directory.0, std::fs::Permissions::from_mode(0o700)).unwrap();
        let marker = first_start_marker(&directory.0).unwrap().unwrap();
        let mut lab = crate::autonomy::tests::Lab::new(2);
        let node = &mut lab.nodes[0];
        let mut initialized = false;
        let bind = Some("127.0.0.1:0".parse().unwrap());
        let result = open_initialized_service(
            node,
            &directory.0,
            true,
            bind,
            &mut initialized,
            |_, guest| {
                assert!(guest.is_some());
                Err::<(), _>(Error::Invalid("GUEST_DEVICE_TEST_FAILURE"))
            },
        );
        let error =
            abandon_first_start(&directory.0, Some(marker), initialized, result.unwrap_err());
        assert!(matches!(error, Error::Invalid("GUEST_DEVICE_TEST_FAILURE")));
        assert!(first_start_marker(&directory.0).unwrap().is_none());
        open_initialized_service(
            node,
            &directory.0,
            false,
            bind,
            &mut initialized,
            |_, guest| {
                assert!(guest.is_some());
                Ok(())
            },
        )
        .unwrap();
    }

    #[test]
    fn member_control_socket_also_accepts_a_private_directory_outside_run_bee() {
        let dir = Dir::new();
        std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = dir.0.join("control.sock");
        assert!(
            super::super::control::prepare_runtime_directory(&socket)
                .unwrap()
                .is_none()
        );
    }
}
