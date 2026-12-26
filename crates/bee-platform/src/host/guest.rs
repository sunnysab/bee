//! Exact leaf addresses/routes on the dedicated nonpersistent TUN, never host networking.
use super::{policy::Config, resource};
use crate::tun;
use bee_core::{Error, HostError, Result, routing::CidrPrefix};
use std::{
    collections::BTreeMap,
    net::IpAddr,
    os::unix::fs::MetadataExt,
    process::{Command, Stdio},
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

    fn check(self) -> Result<()> {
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

pub struct Network {
    scope: Scope,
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
        let mut undo = add.clone();
        undo[usize::from(v6) + 1] = "del".to_owned();
        let changes = vec![Change { add, undo }];
        let scope = Scope::Current(device);
        let undos = scope.run(move || {
            scope.command(
                "ip",
                &["link".to_owned(), "set".to_owned(), tun_name.clone(), "up".to_owned()],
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
        })
    }
}
impl Drop for Network {
    fn drop(&mut self) {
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
