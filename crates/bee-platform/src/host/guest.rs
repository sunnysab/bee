//! Exact leaf addresses/routes on the dedicated nonpersistent TUN, never host networking.
use super::{TIMEOUT, policy::Config, resource};
use crate::tun;
use bee_core::{
    Error, HostError, Result,
    routing::CidrPrefix,
    service::leaf::{Endpoint, Mapping},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    os::unix::fs::MetadataExt,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
struct Change {
    add: Vec<String>,
    undo: Vec<String>,
}
fn plan(mapping: Mapping, endpoint: Endpoint) -> Vec<Change> {
    let (local4, peer4, local6, peer6) = match endpoint {
        Endpoint::Guest => (mapping.guest4(), mapping.member4(), mapping.guest6(), mapping.member6()),
        Endpoint::Member => (mapping.member4(), mapping.guest4(), mapping.member6(), mapping.guest6()),
    };
    let mut changes = Vec::new();
    for (v6, local, peer) in [
        (false, local4.to_string(), peer4.to_string()),
        (true, local6.to_string(), peer6.to_string()),
    ] {
        changes.extend(pair_changes(v6, &local, &peer));
    }
    changes
}
fn pair_changes(v6: bool, local: &str, peer: &str) -> Vec<Change> {
    let width = if v6 { 128 } else { 32 };
    let mut changes = Vec::new();
    let family = if v6 { vec!["-6".to_owned()] } else { vec![] };
    let mut add = family.clone();
    add.extend([
        "address".to_owned(),
        "add".to_owned(),
        format!("{local}/{width}"),
        "dev".to_owned(),
        "bee-guest0".to_owned(),
    ]);
    let mut undo = add.clone();
    undo[family.len() + 1] = "del".to_owned();
    if v6 {
        add.push("nodad".to_owned());
    }
    changes.push(Change { add, undo });
    let mut add = family;
    add.extend([
        "route".to_owned(),
        "add".to_owned(),
        format!("{peer}/{width}"),
        "dev".to_owned(),
        "bee-guest0".to_owned(),
    ]);
    let mut undo = add.clone();
    let offset = usize::from(v6) + 1;
    undo[offset] = "del".to_owned();
    add.extend([
        "src".to_owned(),
        local.to_owned(),
        "advmss".to_owned(),
        "1096".to_owned(),
    ]);
    changes.push(Change { add, undo });
    changes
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
fn abort_arguments(v6: bool, local: String, peer: String, port: u16, local_service: bool) -> Vec<String> {
    let (local, peer) = if v6 {
        (format!("[{local}]"), format!("[{peer}]"))
    } else {
        (local, peer)
    };
    vec![
        "-K".to_owned(),
        "-n".to_owned(),
        "-t".to_owned(),
        if v6 { "-6".to_owned() } else { "-4".to_owned() },
        "src".to_owned(),
        local,
        "dst".to_owned(),
        peer,
        if local_service {
            "sport".to_owned()
        } else {
            "dport".to_owned()
        },
        "=".to_owned(),
        format!(":{port}"),
    ]
}
#[derive(Clone, Copy)]
pub struct Device {
    netns: (u64, u64),
    index: u32,
}

impl Device {
    pub fn current() -> Result<Self> {
        let ns = std::fs::metadata("/proc/thread-self/ns/net")?;
        let socket = std::os::unix::net::UnixDatagram::unbound().map_err(|_| Error::Host(HostError::GuestTunLost))?;
        let index = rustix::net::netdevice::name_to_index(&socket, "bee-guest0")
            .map_err(|_| Error::Host(HostError::GuestTunLost))?;
        Ok(Self {
            netns: (ns.dev(), ns.ino()),
            index,
        })
    }

    pub fn index(self) -> u32 {
        self.index
    }

    fn check(self) -> Result<()> {
        let live = Self::current()?;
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
    sockets: Vec<Vec<String>>,
    aborted: bool,
}
fn l3_changes(locals: &[IpAddr], routes: &[CidrPrefix]) -> Result<Vec<Change>> {
    if locals.is_empty() || locals.len() > 2 {
        return Err(Error::Invalid("L3_ROUTE_SCOPE"));
    }
    let mut families = [false; 2];
    for local in locals {
        let index = usize::from(local.is_ipv6());
        if families[index] || local.is_unspecified() {
            return Err(Error::Invalid("L3_ROUTE_SCOPE"));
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
            return Err(Error::Invalid("L3_ROUTE_SCOPE"));
        };
        if route.is_default() || !route.routable() {
            return Err(Error::Invalid("L3_ROUTE_SCOPE"));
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
    pub fn open(pid: u32, inode: u64, mapping: Mapping, endpoint: Endpoint) -> Result<Self> {
        Self::open_in(Scope::Sibling(pid, inode), mapping, endpoint)
    }

    pub fn open_current(
        device: Device,
        mapping: Mapping,
        policy: &Config,
        endpoints: &BTreeSet<IpAddr>,
    ) -> Result<Self> {
        device.check()?;
        let addresses = BTreeSet::from([mapping.member4().into(), mapping.member6().into()]);
        let routes = BTreeSet::from([
            CidrPrefix::new(mapping.guest4().into(), 32)?,
            CidrPrefix::new(mapping.guest6().into(), 128)?,
        ]);
        resource::check_guest_binding(policy, &addresses, &routes, endpoints, Instant::now() + TIMEOUT)?;
        Self::open_in(Scope::Current(device), mapping, Endpoint::Member)
    }

    /// 在 Guest 自己的业务 namespace 中安装一个或两个 Guest 地址与按授权范围的路由，
    /// 不覆盖默认路由；用于节点级 L3 TUN 运行路径。
    pub fn open_l3(pid: u32, inode: u64, locals: &[IpAddr], routes: &[CidrPrefix]) -> Result<Self> {
        let changes = l3_changes(locals, routes)?;
        let scope = Scope::Sibling(pid, inode);
        Self::install_l3(scope, changes)
    }

    /// 无专门业务 namespace 时，在当前 network namespace 安装同一组 Guest 地址和路由；
    /// 只供已经由调用方隔离的运行环境使用，绝不修改宿主的默认路由或防火墙。
    pub fn open_l3_current(locals: &[IpAddr], routes: &[CidrPrefix]) -> Result<Self> {
        let device = Device::current()?;
        let changes = l3_changes(locals, routes)?;
        Self::install_l3(Scope::Current(device), changes)
    }

    fn install_l3(scope: Scope, changes: Vec<Change>) -> Result<Self> {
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
            sockets: Vec::new(),
            aborted: false,
        })
    }

    /// 仅入站业务交付前安装一条精确到对端 IP 的回程路由；只走本机专用 bee-guest0，
    /// 不安装默认路由或覆盖已有路由，随 Network 结束精确撤销。
    pub fn add_return_route(&mut self, local: IpAddr, remote: IpAddr) -> Result<()> {
        if local.is_unspecified() || remote.is_unspecified() || local.is_ipv4() != remote.is_ipv4() || self.aborted {
            return Err(Error::Invalid("L3_ROUTE_SCOPE"));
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
        add.extend([
            "route".to_owned(),
            "add".to_owned(),
            format!("{remote}/{width}"),
            "dev".to_owned(),
            "bee-guest0".to_owned(),
        ]);
        if let Some(source) = source {
            if source.is_ipv4() != remote.is_ipv4() {
                return Err(Error::Invalid("L3_ROUTE_SCOPE"));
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
            sockets: Vec::new(),
            aborted: false,
        })
    }

    fn open_in(scope: Scope, mapping: Mapping, endpoint: Endpoint) -> Result<Self> {
        let changes = plan(mapping, endpoint);
        let local_service = matches!(
            (endpoint, mapping.direction()),
            (Endpoint::Member, 2) | (Endpoint::Guest, 3)
        );
        let (local4, peer4, local6, peer6) = match endpoint {
            Endpoint::Guest => (mapping.guest4(), mapping.member4(), mapping.guest6(), mapping.member6()),
            Endpoint::Member => (mapping.member4(), mapping.guest4(), mapping.member6(), mapping.guest6()),
        };
        let sockets = vec![
            abort_arguments(
                false,
                local4.to_string(),
                peer4.to_string(),
                mapping.target_port(),
                local_service,
            ),
            abort_arguments(
                true,
                local6.to_string(),
                peer6.to_string(),
                mapping.target_port(),
                local_service,
            ),
        ];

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
            sockets,
            aborted: false,
        })
    }
    pub fn abort_sockets(&mut self) -> Result<()> {
        if self.aborted {
            return Ok(());
        }
        let commands = self.sockets.clone();
        let scope = self.scope;
        scope.run(move || {
            for arguments in commands {
                scope.command("ss", &arguments)?;
            }
            Ok(())
        })?;
        self.aborted = true;
        Ok(())
    }
}
impl Drop for Network {
    fn drop(&mut self) {
        if let Err(error) = self.abort_sockets() {
            eprintln!("GUEST_SOCKET_CLEANUP_FAILED:{error}");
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
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_dedicated_interface_and_exact_routes_are_constructed() {
        for (v6, local, peer, width) in [
            (false, "10.240.1.2", "10.240.1.3", "32"),
            (true, "fd42:7::2", "fd42:7::3", "128"),
        ] {
            let changes = pair_changes(v6, local, peer);
            assert_eq!(changes.len(), 2);
            for change in &changes {
                assert!(change.add.iter().any(|a| a == "bee-guest0"));
                assert!(!change.add.iter().any(|a| a == "default" || a == "replace"));
                assert!(change.undo.iter().any(|a| a == "del"));
            }
            assert!(changes[1].add.contains(&format!("{peer}/{width}")));
            assert!(changes[1].add.windows(2).any(|p| p == ["src", local]));
            assert!(changes[1].add.windows(2).any(|p| p == ["advmss", "1096"]));
        }
    }
    #[test]
    fn abort_filters_target_only_the_owned_pair_and_signed_service_port() {
        for v6 in [false, true] {
            for service in [false, true] {
                let args = abort_arguments(
                    v6,
                    if v6 {
                        "fd42:7::f61e".to_owned()
                    } else {
                        "10.240.1.2".to_owned()
                    },
                    if v6 {
                        "fd42:7::f61f".to_owned()
                    } else {
                        "10.240.1.3".to_owned()
                    },
                    8443,
                    service,
                );
                let (local, peer) = if v6 {
                    ("[fd42:7::f61e]", "[fd42:7::f61f]")
                } else {
                    ("10.240.1.2", "10.240.1.3")
                };
                assert_eq!(&args[4..8], ["src", local, "dst", peer]);
                assert_eq!(&args[8..], [if service { "sport" } else { "dport" }, "=", ":8443"]);
                assert!(!args.iter().any(|arg| arg == "-a" || arg == "all"));
            }
        }
        // The former reserved port is now an ordinary target and is still filtered exactly.
        let args = abort_arguments(false, "10.240.1.2".to_owned(), "10.240.1.3".to_owned(), 47818, false);
        assert_eq!(&args[8..], ["dport", "=", ":47818"]);
    }
    #[test]
    fn socket_filter_uses_unambiguous_ss_address_grammar() {
        for service in [false, true] {
            for v6 in [false, true] {
                let (local, peer) = if v6 {
                    ("fd42:7::f61e", "fd42:7::f61f")
                } else {
                    ("10.240.1.2", "10.240.1.3")
                };
                let args = abort_arguments(v6, local.to_owned(), peer.to_owned(), 8080, service);
                assert_eq!(args[0], "-K");
                run("ss", &args[1..]).unwrap();
            }
        }
    }
}
