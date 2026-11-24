//! Owned-namespace address and route convergence for the management overlay TUN.
//!
//! Every mutation is one `ip` invocation run on a fresh thread inside the exact sibling network
//! namespace that [`crate::tun::in_owned_namespace`] re-verifies, so a recycled pid, a stale inode
//! or a foreign user namespace can never be configured. Only single-host prefixes on the caller's
//! constant interface name are ever touched: no default route, no subnet route, and no host,
//! sysctl, NAT or DNS state. Nothing here is an isolation check; the caller owns that preflight.
use crate::tun::in_owned_namespace;
use mesh_core::{Error, Result};
use std::{
    collections::BTreeSet,
    net::IpAddr,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// `IFNAMSIZ` minus the NUL; the name is a caller constant from `Tun::name`, never remote input.
const NAME_MAX: usize = 15;
/// One lab link never needs more, and an unbounded desired set is refused instead of attempted.
const MAX_ENTRIES: usize = 512;
/// A wedged netlink request must not hang the runtime loop forever.
const TIMEOUT: Duration = Duration::from_secs(5);
// 路由变更逐条等待 ip，减少一批命令中累加的轮询等待。
const POLL: Duration = Duration::from_millis(1);

/// The complete intended state of one version. Only these two completed sets are ever applied, so
/// a caller can never ask for "this route plus whatever was there before".
#[derive(Clone, Debug)]
pub(crate) struct Desired {
    pub(crate) version: u64,
    /// Host addresses (`/32`, `/128`) on the owned link.
    pub(crate) addresses: BTreeSet<IpAddr>,
    /// Host routes into the owned link; disjoint from `addresses`.
    pub(crate) routes: BTreeSet<IpAddr>,
}

impl Desired {
    /// Trust boundary: a desired state is checked whole before a single `ip` call.
    fn validate(&self) -> Result<()> {
        if self.addresses.len() > MAX_ENTRIES || self.routes.len() > MAX_ENTRIES {
            return Err(Error::Invalid("OWNED_ROUTES_TOO_LARGE"));
        }
        if !self
            .addresses
            .iter()
            .chain(self.routes.iter())
            .all(|address| unicast(*address))
        {
            return Err(Error::Invalid("OWNED_ROUTES_NOT_UNICAST"));
        }
        if !self.addresses.is_disjoint(&self.routes) {
            // Such an address would be local and remote at the same time.
            return Err(Error::Invalid("OWNED_ROUTES_OVERLAP"));
        }
        Ok(())
    }
}

/// Pure difference between the last completed state and one desired version.
struct Delta {
    stale_routes: Vec<IpAddr>,
    stale_addresses: Vec<IpAddr>,
    new_addresses: Vec<IpAddr>,
    new_routes: Vec<IpAddr>,
}

fn delta(addresses: &BTreeSet<IpAddr>, routes: &BTreeSet<IpAddr>, desired: &Desired) -> Delta {
    Delta {
        stale_routes: routes.difference(&desired.routes).copied().collect(),
        stale_addresses: addresses.difference(&desired.addresses).copied().collect(),
        new_addresses: desired.addresses.difference(addresses).copied().collect(),
        new_routes: desired.routes.difference(routes).copied().collect(),
    }
}

/// Exactly what the kernel has confirmed in the owned namespace, one verified call at a time.
enum Context {
    Owned {
        pid: u32,
        inode: u64,
    },
    Host {
        resource: Box<crate::service::host::resource::Resource>,
        deadline: Instant,
    },
}

pub(crate) struct Routes {
    context: Context,
    interface: String,
    version: Option<u64>,
    /// Content accepted for the last complete version, kept only to refuse a same-version rewrite.
    accepted: Option<(u64, BTreeSet<IpAddr>, BTreeSet<IpAddr>)>,
    addresses: BTreeSet<IpAddr>,
    routes: BTreeSet<IpAddr>,
}

impl Routes {
    /// `interface` must be the constant TUN name; `pid`/`inode` are re-verified per operation.
    pub(crate) fn new(pid: u32, inode: u64, interface: &str) -> Result<Self> {
        check_interface(interface)?;
        Ok(Self {
            context: Context::Owned { pid, inode },
            interface: interface.to_owned(),
            version: None,
            accepted: None,
            addresses: BTreeSet::new(),
            routes: BTreeSet::new(),
        })
    }

    pub(crate) fn host(resource: crate::service::host::resource::Resource) -> Self {
        Self {
            interface: resource.interface().to_owned(),
            context: Context::Host {
                resource: Box::new(resource),
                deadline: Instant::now(),
            },
            version: None,
            accepted: None,
            addresses: BTreeSet::new(),
            routes: BTreeSet::new(),
        }
    }

    /// Host requests share one deadline, including validation and every kernel operation.
    pub(crate) fn apply_host(
        &mut self,
        desired: &Desired,
        endpoints: &BTreeSet<IpAddr>,
        deadline: Instant,
    ) -> Result<()> {
        desired.validate()?;
        if self
            .accepted
            .as_ref()
            .is_some_and(|(version, _, _)| desired.version < *version)
        {
            return Err(Error::Invalid("HOST_ROUTES_STALE_VERSION"));
        }
        let Context::Host {
            resource,
            deadline: current,
        } = &mut self.context
        else {
            return Err(Error::Invalid("HOST_ROUTES_CONTEXT_REQUIRED"));
        };
        resource.validate(&desired.addresses, &desired.routes, endpoints, deadline)?;
        *current = deadline;
        self.apply(desired)
    }

    pub(crate) fn fence_host(&mut self, deadline: Instant) -> Result<()> {
        let Context::Host {
            resource,
            deadline: current,
        } = &mut self.context
        else {
            return Err(Error::Invalid("HOST_ROUTES_CONTEXT_REQUIRED"));
        };
        resource.check()?;
        *current = deadline;
        self.fence()
    }

    pub(crate) fn check_host(&self, endpoints: &BTreeSet<IpAddr>, deadline: Instant) -> Result<()> {
        let Context::Host { resource, .. } = &self.context else {
            return Err(Error::Invalid("HOST_ROUTES_CONTEXT_REQUIRED"));
        };
        resource.validate(&self.addresses, &self.routes, endpoints, deadline)
    }

    /// Version of the last fully applied state; a failed `apply` never advances it.
    pub(crate) fn version(&self) -> Option<u64> {
        self.version
    }

    /// Converges the owned namespace to `desired`: withdraw stale routes, then stale addresses,
    /// then install new addresses, then new routes. Each successful `ip` call updates the
    /// completed set immediately, so a failed call leaves the state at what the kernel accepted
    /// and retrying the same version resumes instead of replaying.
    pub(crate) fn apply(&mut self, desired: &Desired) -> Result<()> {
        desired.validate()?;
        self.check_version(desired)?;
        if self.version == Some(desired.version)
            && self.addresses == desired.addresses
            && self.routes == desired.routes
        {
            return Ok(());
        }
        // A down link silently drops every packet these routes would steer.
        self.link_up()?;
        let delta = delta(&self.addresses, &self.routes, desired);
        for address in delta.stale_routes {
            self.route(false, address)?;
        }
        for address in delta.stale_addresses {
            self.address(false, address)?;
        }
        for address in delta.new_addresses {
            self.address(true, address)?;
        }
        for address in delta.new_routes {
            self.route(true, address)?;
        }
        self.version = Some(desired.version);
        self.accepted = Some((
            desired.version,
            desired.addresses.clone(),
            desired.routes.clone(),
        ));
        Ok(())
    }

    /// Fail-closed fencing is not a newly materialized version; old accepted content stays pinned.
    pub(crate) fn fence(&mut self) -> Result<()> {
        for address in self.routes.iter().copied().collect::<Vec<_>>() {
            self.route(false, address)?;
        }
        for address in self.addresses.iter().copied().collect::<Vec<_>>() {
            self.address(false, address)?;
        }
        self.version = None;
        Ok(())
    }

    /// A successful version cannot later refer to different content.
    fn check_version(&self, desired: &Desired) -> Result<()> {
        match &self.accepted {
            Some((version, addresses, routes))
                if *version == desired.version
                    && (*addresses != desired.addresses || *routes != desired.routes) =>
            {
                Err(Error::Invalid("OWNED_ROUTES_VERSION_CONFLICT"))
            }
            _ => Ok(()),
        }
    }

    fn link_up(&self) -> Result<()> {
        self.ip(
            "OWNED_IP_LINK_UP",
            command(&["link", "set", "dev", self.interface.as_str(), "up"]),
        )
    }

    fn address(&mut self, add: bool, address: IpAddr) -> Result<()> {
        let prefix = host_prefix(address);
        let mut args = command(&[
            family(address),
            "address",
            if add { "add" } else { "del" },
            prefix.as_str(),
            "dev",
            self.interface.as_str(),
        ]);
        if add && address.is_ipv6() {
            // The peer owns this address by construction, so detection has nothing to resolve.
            args.push("nodad".to_owned());
        }
        self.ip(
            if add {
                "OWNED_IP_ADDRESS_ADD"
            } else {
                "OWNED_IP_ADDRESS_DEL"
            },
            args,
        )?;
        if add {
            self.addresses.insert(address);
        } else {
            self.addresses.remove(&address);
        }
        Ok(())
    }

    fn route(&mut self, add: bool, address: IpAddr) -> Result<()> {
        let prefix = host_prefix(address);
        let args = command(&[
            family(address),
            "route",
            if add { "add" } else { "del" },
            prefix.as_str(),
            "dev",
            self.interface.as_str(),
        ]);
        self.ip(
            if add {
                "OWNED_IP_ROUTE_ADD"
            } else {
                "OWNED_IP_ROUTE_DEL"
            },
            args,
        )?;
        if add {
            self.routes.insert(address);
        } else {
            self.routes.remove(&address);
        }
        Ok(())
    }

    /// One operation, its own owned-namespace re-verification, its own bounded child.
    fn ip(&self, kind: &'static str, args: Vec<String>) -> Result<()> {
        match &self.context {
            Context::Owned { pid, inode } => {
                let (pid, inode) = (*pid, *inode);
                in_owned_namespace(pid, inode, move || run(kind, &args))
            }
            Context::Host { resource, deadline } => resource.run(kind, &args, *deadline),
        }
    }
}

/// Argument arrays only: the interface name and prefixes are validated, never shell text.
fn command(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|part| (*part).to_owned()).collect()
}

/// One `ip` call, killed at the deadline. Both streams are discarded so no diagnostic can carry
/// local secret material into an event; only the exit status is reported.
fn run(kind: &'static str, args: &[String]) -> Result<()> {
    let mut child = Command::new("ip")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Some(status) = child.try_wait()? {
            return if status.success() {
                Ok(())
            } else {
                Err(Error::Invalid(kind))
            };
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::Invalid("OWNED_IP_TIMEOUT"));
        }
        std::thread::sleep(POLL);
    }
}

fn host_prefix(address: IpAddr) -> String {
    match address {
        IpAddr::V4(address) => format!("{address}/32"),
        IpAddr::V6(address) => format!("{address}/128"),
    }
}

fn family(address: IpAddr) -> &'static str {
    if address.is_ipv6() { "-6" } else { "-4" }
}

/// Host unicast only. IPv6 must be unique-local (`fc00::/7`): global, link-local, loopback and
/// multicast are all refused, and IPv4 refuses unspecified, loopback, multicast and broadcast.
fn unicast(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            !(address.is_unspecified()
                || address.is_loopback()
                || address.is_multicast()
                || address.is_broadcast())
        }
        IpAddr::V6(address) => address.octets()[0] & 0xfe == 0xfc,
    }
}

fn check_interface(interface: &str) -> Result<()> {
    // Narrower than the TUN name check: only letters, digits and `_`, so no argument can look like
    // an option, a namespace name or a shell word.
    let bytes = interface.as_bytes();
    let valid = (1..=NAME_MAX).contains(&bytes.len())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_');
    if valid {
        Ok(())
    } else {
        Err(Error::Invalid("BAD_OWNED_INTERFACE"))
    }
}

#[cfg(test)]
mod tests;
