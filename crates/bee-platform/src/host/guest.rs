//! Exact leaf addresses/routes on the dedicated nonpersistent TUN, never host networking.
use super::{policy::Config, resource};
use crate::tun;
use bee_core::{Error, HostError, Result, routing::CidrPrefix};
use std::{
    collections::BTreeMap,
    net::IpAddr,
    os::unix::fs::MetadataExt,
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};
struct Change {
    add: Vec<String>,
    undo: Vec<String>,
}
fn run(program: &'static str, arguments: &[String]) -> Result<()> {
    eprintln!(
        "GUEST_OWNED_NETWORK_COMMAND:{}",
        serde_json::json!({"program":program,"argv":arguments})
    );
    let mut child = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()?;
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return if status.success() {
                Ok(())
            } else {
                Err(Error::Host(HostError::GuestOwnedNetworkCommandFailed))
            };
        }
        if start.elapsed() >= Duration::from_millis(500) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::Host(HostError::GuestOwnedNetworkCommandTimeout));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
#[derive(Clone, Copy)]
pub struct Device {
    netns: (u64, u64),
    index: u32,
    name: [u8; 16],
    name_len: u8,
}

impl Device {
    pub fn current() -> Result<Self> {
        Self::open("bee-guest0")
    }

    pub fn open(name: &str) -> Result<Self> {
        // 记录实际接口名，后续校验与路由均按该名称定位，避免多实例固定 bee-guest0 撞名。
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() >= 16 || bytes.contains(&0) {
            return Err(Error::Host(HostError::GuestTunLost));
        }
        let ns = std::fs::metadata("/proc/thread-self/ns/net")?;
        let socket = std::os::unix::net::UnixDatagram::unbound().map_err(|_| Error::Host(HostError::GuestTunLost))?;
        let index =
            rustix::net::netdevice::name_to_index(&socket, name).map_err(|_| Error::Host(HostError::GuestTunLost))?;
        let mut stored = [0u8; 16];
        stored[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            netns: (ns.dev(), ns.ino()),
            index,
            name: stored,
            name_len: bytes.len() as u8,
        })
    }

    pub fn name(&self) -> &str {
        std::str::from_utf8(&self.name[..usize::from(self.name_len)]).unwrap_or_default()
    }

    pub fn index(self) -> u32 {
        self.index
    }

    pub(super) fn check(self) -> Result<()> {
        let live = Self::open(self.name())?;
        if self.netns != live.netns || self.index != live.index {
            return Err(Error::Host(HostError::GuestTunLost));
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Scope {
    Sibling(u32, u64),
    Current(Device),
}

impl Scope {
    fn run<T: Send + 'static>(self, f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
        match self {
            Self::Sibling(pid, inode) => tun::in_owned_namespace(pid, inode, f),
            Self::Current(device) => {
                device.check()?;
                f()
            }
        }
    }

    fn command(self, program: &'static str, arguments: &[String]) -> Result<()> {
        let program = match self {
            Self::Current(device) => {
                device.check()?;
                if program == "ip" {
                    resource::ip_path()
                } else {
                    "/usr/bin/ss"
                }
            }
            Self::Sibling(..) => program,
        };
        run(program, arguments)
    }
}

/// 只在同一实例内共享。写者先预留代次，锁外执行命令，再发布；读者核对前后代次。
#[derive(Clone, Default)]
pub(super) struct GatewayRoutes(Arc<Mutex<Registry>>);

#[derive(Default)]
struct Registry {
    revision: u64,
    entries: BTreeMap<IpAddr, GatewayRoute>,
}

pub(super) const GUEST_PROTOCOL: u8 = 67;

#[derive(Clone)]
pub(super) struct GatewayRoute {
    pub device: Device,
    pub source: Option<IpAddr>,
    pub metric: u32,
    phase: Arc<AtomicU8>,
}

impl GatewayRoutes {
    fn lock(&self, deadline: Instant) -> Result<std::sync::MutexGuard<'_, Registry>> {
        loop {
            if Instant::now() >= deadline {
                return Err(Error::Host(HostError::CheckDeadline));
            }
            match self.0.try_lock() {
                Ok(guard) => return Ok(guard),
                Err(std::sync::TryLockError::WouldBlock) => std::thread::yield_now(),
                Err(_) => return Err(Error::Host(HostError::GuestTunLost)),
            }
        }
    }

    #[cfg(test)]
    pub(super) fn check_stale_release(&self, ip: IpAddr) -> impl Drop {
        let device = Device {
            netns: (0, 0),
            index: 7,
            name: [0; 16],
            name_len: 0,
        };
        let first = self.reserve(ip, device, None).unwrap();
        assert!(self.reserve(ip, device, None).is_err());
        assert!(self.reserve("10.7.128.5".parse().unwrap(), device, None).is_err());
        let stale = first.route.clone();
        assert!(first.route.begin_removal());
        assert!(self.reserve(ip, device, None).is_err());
        let guard = self.0.lock().unwrap();
        drop(first);
        drop(guard);
        assert!(self.snapshot(Instant::now() + super::TIMEOUT).unwrap().1.is_empty());
        let next = self.reserve(ip, device, None).unwrap();
        // 发布和释放均不再获取登记锁；过期对象只能操作自身代次。
        let guard = self.0.lock().unwrap();
        assert!(next.publish().is_ok());
        assert!(!stale.begin_removal());
        assert!(Reservation { route: stale }.publish().is_err());
        drop(guard);
        assert_eq!(
            self.snapshot(Instant::now() + super::TIMEOUT).unwrap().1[&ip].metric,
            next.route.metric
        );
        next
    }

    fn reserve(&self, ip: IpAddr, device: Device, source: Option<IpAddr>) -> Result<Reservation> {
        let mut state = self.lock(Instant::now() + super::TIMEOUT)?;
        state.reap();
        if state.entries.contains_key(&ip) {
            return Err(Error::Host(HostError::RouteConflict));
        }
        // 同族新增不能同时消费同一个剩余槽位。正在删除的路由在内核消失前仍计入预算。
        if state.entries.len() >= crate::routes::VIEW_CAPACITY
            || state
                .entries
                .iter()
                .any(|(other, route)| other.is_ipv4() == ip.is_ipv4() && !route.live())
        {
            return Err(Error::Host(HostError::RouteLimit));
        }
        state.revision += 1;
        let metric = u32::try_from(state.revision).map_err(|_| Error::Host(HostError::RouteLimit))?;
        let route = GatewayRoute {
            device,
            source,
            metric,
            phase: Arc::new(AtomicU8::new(INSTALLING)),
        };
        state.entries.insert(ip, route.clone());
        Ok(Reservation { route })
    }

    pub(super) fn snapshot(&self, deadline: Instant) -> Result<(u64, BTreeMap<IpAddr, GatewayRoute>)> {
        loop {
            let mut state = self.lock(deadline)?;
            state.reap();
            if state.entries.values().all(GatewayRoute::live) {
                return Ok((state.revision, state.entries.clone()));
            }
            drop(state);
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    pub(super) fn current(&self, revision: u64, deadline: Instant) -> Result<bool> {
        let state = self.lock(deadline)?;
        Ok(state.revision == revision && state.entries.values().all(GatewayRoute::live))
    }
}

const INSTALLING: u8 = 0;
const LIVE: u8 = 1;
const REMOVING: u8 = 2;
const RETIRED: u8 = 3;
const UNCERTAIN: u8 = 4;

impl Registry {
    fn reap(&mut self) {
        let before = self.entries.len();
        self.entries.retain(|_, r| r.phase.load(Ordering::Acquire) != RETIRED);
        if before != self.entries.len() {
            self.revision += 1;
        }
    }
}

impl GatewayRoute {
    fn live(&self) -> bool {
        self.phase.load(Ordering::Acquire) == LIVE
    }

    fn begin_removal(&self) -> bool {
        self.phase
            .try_update(Ordering::AcqRel, Ordering::Acquire, |old| {
                matches!(old, INSTALLING | LIVE).then_some(REMOVING)
            })
            .is_ok()
    }
}

/// 只有这一代的持有者可以发布或结束；即使登记锁不可用，析构也不留下待发布项。
struct Reservation {
    route: GatewayRoute,
}

impl Reservation {
    fn publish(&self) -> Result<()> {
        self.route
            .phase
            .compare_exchange(INSTALLING, LIVE, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| Error::Host(HostError::GuestTunLost))
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.route.phase.load(Ordering::Acquire) != UNCERTAIN {
            self.route.phase.store(RETIRED, Ordering::Release);
        }
    }
}

pub struct Network {
    scope: Scope,
    gateway: Option<Reservation>,
    undos: Vec<Vec<String>>,
    return_routes: BTreeMap<IpAddr, Vec<String>>,
}
fn routed_changes(locals: &[IpAddr], routes: &[CidrPrefix]) -> Result<Vec<Change>> {
    if locals.is_empty() || locals.len() > 2 {
        return Err(Error::Invalid("GUEST_ROUTE_SCOPE"));
    }
    let mut families = [false; 2];
    for local in locals {
        let index = usize::from(local.is_ipv6());
        if families[index] || local.is_unspecified() {
            return Err(Error::Invalid("GUEST_ROUTE_SCOPE"));
        }
        families[index] = true;
    }
    let mut changes = Vec::new();
    for local in locals {
        let v6 = local.is_ipv6();
        let width = if v6 { 128 } else { 32 };
        let mut add = if v6 { vec!["-6".to_owned()] } else { Vec::new() };
        add.extend([
            "address".to_owned(),
            "add".to_owned(),
            format!("{local}/{width}"),
            "dev".to_owned(),
            "bee-guest0".to_owned(),
        ]);
        if v6 {
            add.push("nodad".to_owned());
        }
        let mut undo = add.clone();
        undo[usize::from(v6) + 1] = "del".to_owned();
        changes.push(Change { add, undo });
    }
    for route in routes {
        let v6 = route.addr().is_ipv6();
        let Some(local) = locals.iter().find(|local| local.is_ipv6() == v6) else {
            return Err(Error::Invalid("GUEST_ROUTE_SCOPE"));
        };
        if route.is_default() || !route.routable() {
            return Err(Error::Invalid("GUEST_ROUTE_SCOPE"));
        }
        let mut add = if v6 { vec!["-6".to_owned()] } else { Vec::new() };
        add.extend([
            "route".to_owned(),
            "add".to_owned(),
            route.to_string(),
            "dev".to_owned(),
            "bee-guest0".to_owned(),
            "src".to_owned(),
            local.to_string(),
            "advmss".to_owned(),
            "1096".to_owned(),
        ]);
        let mut undo = add.clone();
        undo[usize::from(v6) + 1] = "del".to_owned();
        changes.push(Change { add, undo });
    }
    Ok(changes)
}

pub(super) fn check_return_slot(routes: &[bee_interface::RouteInfo], remote: IpAddr) -> Result<()> {
    // 快照已按地址族区分；所有表和其他接口的路由都占用下一次读回的容量。
    if routes.len() >= bee_interface::ROUTE_DUMP_CAPACITY {
        return Err(Error::Host(HostError::RouteLimit));
    }
    let width = if remote.is_ipv4() { 32 } else { 128 };
    if routes
        .iter()
        .any(|route| route.table == 254 && route.destination == remote && route.prefix_len == width)
    {
        return Err(Error::Host(HostError::RouteConflict));
    }
    Ok(())
}

impl Network {
    /// 在 Guest 自己的业务 namespace 中安装一个或两个 Guest 地址与按授权范围的路由，
    /// 不覆盖默认路由；用于节点级 Guest 网络 TUN 运行路径。
    pub fn open_routed(pid: u32, inode: u64, locals: &[IpAddr], routes: &[CidrPrefix]) -> Result<Self> {
        let changes = routed_changes(locals, routes)?;
        let scope = Scope::Sibling(pid, inode);
        Self::install_routed(scope, changes)
    }

    /// 无专门业务 namespace 时，在当前 network namespace 安装同一组 Guest 地址和路由；
    /// 只供已经由调用方隔离的运行环境使用，绝不修改宿主的默认路由或防火墙。
    pub fn open_routed_current(locals: &[IpAddr], routes: &[CidrPrefix]) -> Result<Self> {
        let device = Device::current()?;
        let changes = routed_changes(locals, routes)?;
        Self::install_routed(Scope::Current(device), changes)
    }

    fn install_routed(scope: Scope, changes: Vec<Change>) -> Result<Self> {
        let undos = scope.run(move || {
            scope.command(
                "ip",
                &[
                    "link".to_owned(),
                    "set".to_owned(),
                    "bee-guest0".to_owned(),
                    "up".to_owned(),
                ],
            )?;
            let mut undos: Vec<Vec<String>> = Vec::new();
            for change in changes {
                if let Err(error) = scope.command("ip", &change.add) {
                    for undo in undos.iter().rev() {
                        let _ = scope.command("ip", undo);
                    }
                    return Err(error);
                }
                undos.push(change.undo);
            }
            Ok(undos)
        })?;
        Ok(Self {
            scope,
            undos,
            return_routes: BTreeMap::new(),
            gateway: None,
        })
    }

    /// 仅入站业务交付前安装一条精确到对端 IP 的回程路由；只走本机专用 bee-guest0，
    /// 不安装默认路由或覆盖已有路由，随 Network 结束精确撤销。
    pub fn add_return_route(&mut self, local: IpAddr, remote: IpAddr) -> Result<()> {
        if local.is_unspecified() || remote.is_unspecified() || local.is_ipv4() != remote.is_ipv4() {
            return Err(Error::Invalid("GUEST_ROUTE_SCOPE"));
        }
        let v6 = remote.is_ipv6();
        let width = if v6 { 128 } else { 32 };
        let mut add = if v6 { vec!["-6".to_owned()] } else { Vec::new() };
        add.extend([
            "route".to_owned(),
            "add".to_owned(),
            format!("{remote}/{width}"),
            "dev".to_owned(),
            "bee-guest0".to_owned(),
            "src".to_owned(),
            local.to_string(),
            "advmss".to_owned(),
            "1096".to_owned(),
        ]);
        let mut undo = add.clone();
        undo[usize::from(v6) + 1] = "del".to_owned();
        let scope = self.scope;
        scope.run(move || scope.command("ip", &add))?;
        self.undos.push(undo.clone());
        self.return_routes.insert(remote, undo);
        Ok(())
    }

    /// 回收一条由 add_return_route 安装的精确回程路由；失败时保留在 Drop 清除集合中。
    pub fn remove_return_route(&mut self, remote: IpAddr) -> Result<()> {
        let Some(undo) = self.return_routes.get(&remote).cloned() else {
            return Ok(());
        };
        let scope = self.scope;
        let removal = undo.clone();
        scope.run(move || scope.command("ip", &removal))?;
        self.return_routes.remove(&remote);
        self.undos.retain(|entry| entry != &undo);
        Ok(())
    }

    /// 在 Member 已拥有的 TUN namespace 中安装一条精确到 Guest 地址的回报路由；
    /// 删除整个授权/会话时由 [`Network`] 的 Drop 精确撤销。
    pub fn open_route_current(device: Device, remote: IpAddr, source: Option<IpAddr>, policy: &Config) -> Result<Self> {
        Self::install_return(device, remote, source, policy, |args| {
            Scope::Current(device).command("ip", args)
        })
    }

    pub(super) fn install_return(
        device: Device,
        remote: IpAddr,
        source: Option<IpAddr>,
        policy: &Config,
        install: impl FnOnce(&[String]) -> Result<()>,
    ) -> Result<Self> {
        device.check()?;
        policy.check_guest_addresses(std::iter::once(remote))?;
        let v6 = remote.is_ipv6();
        let width = if v6 { 128 } else { 32 };
        let mut add = if v6 { vec!["-6".to_owned()] } else { Vec::new() };
        // 回程路由与 link up 使用设备实际接口名，避免多实例落到固定 bee-guest0。
        let tun_name = device.name().to_owned();
        add.extend([
            "route".to_owned(),
            "add".to_owned(),
            format!("{remote}/{width}"),
            "dev".to_owned(),
            tun_name.clone(),
        ]);
        if let Some(source) = source {
            if source.is_ipv4() != remote.is_ipv4() {
                return Err(Error::Invalid("GUEST_ROUTE_SCOPE"));
            }
            add.extend(["src".to_owned(), source.to_string()]);
        }
        // 使用独立 metric 后，内核允许同目的的不同优先级路由并存。不得覆盖已有精确路由。
        let family = if v6 {
            bee_interface::AddressFamily::Ipv6
        } else {
            bee_interface::AddressFamily::Ipv4
        };
        let reservation = policy.guest_routes.reserve(remote, device, source)?;
        let metric = reservation.route.metric;
        add.extend([
            "proto".to_owned(),
            GUEST_PROTOCOL.to_string(),
            "metric".to_owned(),
            metric.to_string(),
        ]);
        let mut undo = add.clone();
        undo[usize::from(v6) + 1] = "del".to_owned();
        let scope = Scope::Current(device);
        let deadline = Instant::now() + super::TIMEOUT;
        check_return_slot(&bee_interface::routes(family, deadline)?, remote)?;
        scope.command("ip", &["link".to_owned(), "set".to_owned(), tun_name, "up".to_owned()])?;
        // 设备启用也可能新增内核路由；写入前在同一期限内重新检查。
        check_return_slot(&bee_interface::routes(family, deadline)?, remote)?;
        // 成功写入后不再抢登记锁。先由 Network 接管本代精确撤销，再对读者发布。
        let mut network = Self {
            scope,
            undos: vec![undo],
            return_routes: BTreeMap::new(),
            gateway: Some(reservation),
        };
        if let Err(error) = install(&add) {
            // 明确拒绝不取得所有权。超时可能发生在内核已经安装之后，须先读回再精确撤销。
            let undo = network.undos.pop().expect("已准备精确撤销");
            if matches!(error, Error::Host(HostError::GuestOwnedNetworkCommandTimeout)) {
                let route = &network.gateway.as_ref().expect("已预留回程").route;
                route.phase.store(UNCERTAIN, Ordering::Release);
                if resource::return_installed(remote, route)? {
                    let removal = scope.command("ip", &undo);
                    if resource::return_installed(remote, route)? {
                        return Err(removal.err().unwrap_or(Error::Host(HostError::GuestTunLost)));
                    }
                }
                route.phase.store(RETIRED, Ordering::Release);
            }
            return Err(error);
        }
        network.gateway.as_ref().expect("已预留回程").publish()?;
        Ok(network)
    }
}
impl Drop for Network {
    fn drop(&mut self) {
        if let Some(reservation) = &self.gateway
            && !reservation.route.begin_removal()
        {
            return;
        }
        if self.undos.is_empty() {
            return;
        }
        let undos = std::mem::take(&mut self.undos);
        let scope = self.scope;
        let _ = scope.run(move || {
            for undo in undos.iter().rev() {
                let _ = scope.command("ip", undo);
            }
            Ok(())
        });
    }
}
