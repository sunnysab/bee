//! Exact leaf addresses/routes on the dedicated nonpersistent TUN, never host networking.
use super::super::host::{self, policy::Config};
use bee_platform::tun;
use bee_core::{
    Error, Result,
    routing::CidrPrefix,
    service::leaf::{Endpoint, Mapping},
};
use std::{
    collections::BTreeSet,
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
        Endpoint::Guest => (
            mapping.guest4(),
            mapping.member4(),
            mapping.guest6(),
            mapping.member6(),
        ),
        Endpoint::Member => (
            mapping.member4(),
            mapping.guest4(),
            mapping.member6(),
            mapping.guest6(),
        ),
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
                Err(Error::Invalid("GUEST_OWNED_NETWORK_COMMAND_FAILED"))
            };
        }
        if start.elapsed() >= Duration::from_millis(500) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::Invalid("GUEST_OWNED_NETWORK_COMMAND_TIMEOUT"));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
fn abort_arguments(
    v6: bool,
    local: String,
    peer: String,
    port: u16,
    local_service: bool,
) -> Vec<String> {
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
pub(super) struct Device {
    netns: (u64, u64),
    index: u32,
}

impl Device {
    pub(super) fn current() -> Result<Self> {
        let ns = std::fs::metadata("/proc/thread-self/ns/net")?;
        // SAFETY: the interface name is a static NUL-terminated C string.
        let index = unsafe { libc::if_nametoindex(c"bee-guest0".as_ptr()) };
        if index == 0 {
            return Err(Error::Invalid("GUEST_TUN_LOST"));
        }
        Ok(Self {
            netns: (ns.dev(), ns.ino()),
            index,
        })
    }

    pub(super) fn index(self) -> u32 {
        self.index
    }

    fn check(self) -> Result<()> {
        let live = Self::current()?;
        if self.netns != live.netns || self.index != live.index {
            return Err(Error::Invalid("GUEST_TUN_LOST"));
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
                    host::resource::ip_path()
                } else {
                    "/usr/bin/ss"
                }
            }
            Self::Sibling(..) => program,
        };
        run(program, arguments)
    }
}

pub(super) struct Network {
    scope: Scope,
    undos: Vec<Vec<String>>,
    sockets: Vec<Vec<String>>,
    aborted: bool,
}
impl Network {
    pub fn open(pid: u32, inode: u64, mapping: Mapping, endpoint: Endpoint) -> Result<Self> {
        Self::open_in(Scope::Sibling(pid, inode), mapping, endpoint)
    }

    pub(super) fn open_current(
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
        host::resource::check_guest_binding(
            policy,
            &addresses,
            &routes,
            endpoints,
            Instant::now() + host::TIMEOUT,
        )?;
        Self::open_in(Scope::Current(device), mapping, Endpoint::Member)
    }

    fn open_in(scope: Scope, mapping: Mapping, endpoint: Endpoint) -> Result<Self> {
        let changes = plan(mapping, endpoint);
        let local_service = matches!(
            (endpoint, mapping.direction()),
            (Endpoint::Member, 2) | (Endpoint::Guest, 3)
        );
        let (local4, peer4, local6, peer6) = match endpoint {
            Endpoint::Guest => (
                mapping.guest4(),
                mapping.member4(),
                mapping.guest6(),
                mapping.member6(),
            ),
            Endpoint::Member => (
                mapping.member4(),
                mapping.guest4(),
                mapping.member6(),
                mapping.guest6(),
            ),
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
                assert_eq!(
                    &args[8..],
                    [if service { "sport" } else { "dport" }, "=", ":8443"]
                );
                assert!(!args.iter().any(|arg| arg == "-a" || arg == "all"));
            }
        }
        // The former reserved port is now an ordinary target and is still filtered exactly.
        let args = abort_arguments(
            false,
            "10.240.1.2".to_owned(),
            "10.240.1.3".to_owned(),
            47818,
            false,
        );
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
