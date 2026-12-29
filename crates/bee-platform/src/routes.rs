//! Owned-namespace address and route convergence for the management overlay TUN.
//!
//! Every mutation is one `ip` invocation run on a fresh thread inside the exact sibling network
//! namespace that [`crate::tun::in_owned_namespace`] re-verifies, so a recycled pid, a stale inode
//! or a foreign user namespace can never be configured. Only the caller's constant interface name
//! is ever touched: no host address, no policy rule and no DNS state. Nothing here is an isolation
//! check; the caller owns that preflight.
//!
//! Routes are whole prefixes, not host addresses: a member host route (`/32`, `/128`) and a
//! transit prefix learned from a verified route advertisement are installed by the same call, and
//! a subnet gateway or exit node needs the wider form. Kernel forwarding and masquerade are a
//! separate, opt-in part of the same version: only a node that publishes a prefix asks for them.
use crate::host::policy::PEERING_RULE_PROTOCOL;
use crate::tun::in_owned_namespace;
use bee_core::{DecodeError, Error, HostError, Result, routing::CidrPrefix};
use std::{
    collections::BTreeSet,
    net::IpAddr,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// `IFNAMSIZ` minus the NUL; the name is a caller constant from `Tun::name`, never remote input.
const NAME_MAX: usize = 15;
/// 单份物化意图按一份 Linux 路由快照预留空间。地址、主表与私有表路由、
/// 策略源和 NAT 各占一个目标槽位，不能把同一预算分给每个集合各用一次。
pub const VIEW_CAPACITY: usize = bee_interface::ROUTE_DUMP_CAPACITY;
/// A wedged netlink request must not hang the runtime loop forever.
const TIMEOUT: Duration = Duration::from_secs(5);
// 路由变更逐条等待 ip，减少一批命令中累加的轮询等待。
const POLL: Duration = Duration::from_millis(1);

/// The complete intended state of one version. Only these completed sets are ever applied, so a
/// caller can never ask for "this route plus whatever was there before".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Desired {
    pub version: u64,
    /// Host addresses (`/32`, `/128`) on the owned link. An address is never a prefix.
    pub addresses: BTreeSet<IpAddr>,
    /// Prefixes steered into the owned link, from `/0` through a host route.
    pub routes: BTreeSet<CidrPrefix>,
    /// 跨网 peering 的导入前缀；启用 `[peering_routing]` 时安装到实例私有表。
    pub peering_routes: BTreeSet<CidrPrefix>,
    /// 本实例跨网映射导出的本网前缀，用于按源地址选择私有表。
    pub peering_sources: BTreeSet<CidrPrefix>,
    /// Prefixes whose traffic this node masquerades towards the underlay.
    ///
    /// These are the node's *own* published prefixes, taken from local configuration. A remote
    /// advertisement's `masquerade` bit never reaches this set: whether this host performs NAT is
    /// decided here, by the administrator, and not by whoever advertised a route.
    pub masquerade: BTreeSet<CidrPrefix>,
    /// Whether the kernel may forward between the overlay link and the underlay. Set only while
    /// this node publishes a prefix; a node that merely consumes someone else's subnet leaves it
    /// false and needs no forwarding, no NAT and no wider route.
    pub forward: bool,
}

impl Desired {
    /// Trust boundary: a desired state is checked whole before a single `ip` call.
    fn validate(&self) -> Result<()> {
        self.validate_with_pools(&BTreeSet::new())
    }

    fn validate_with_pools(&self, pools: &BTreeSet<CidrPrefix>) -> Result<()> {
        if self.addresses.len()
            + self.routes.len()
            + self.peering_routes.len()
            + self.peering_sources.len()
            + self.masquerade.len()
            > VIEW_CAPACITY
        {
            return Err(Error::Host(HostError::OwnedRoutesTooLarge));
        }
        // 地址永远只允许单播主机地址；主机路由沿用既有判定，保持既有行为逐字不变。
        if !self.addresses.iter().all(|address| unicast(*address))
            || !self.routes.iter().all(CidrPrefix::routable)
            || !self
                .peering_routes
                .iter()
                .all(|prefix| CidrPrefix::routable(prefix) && !prefix.is_default())
            || !self
                .peering_sources
                .iter()
                .all(|prefix| CidrPrefix::routable(prefix) && !prefix.is_default())
            || !self.masquerade.iter().all(CidrPrefix::routable)
        {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "owned addresses or routes",
                reason: "address or prefix is not routable",
            }));
        }
        // 仅经独立授权的池路由可覆盖本机地址，内核 local 表仍保留精确主机地址。
        if self
            .routes
            .difference(pools)
            .any(|route| self.addresses.iter().any(|address| route.contains(*address)))
        {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "owned routes",
                reason: "route covers a local address",
            }));
        }
        if self
            .peering_routes
            .iter()
            .any(|route| self.addresses.iter().any(|address| route.contains(*address)))
        {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "owned peering routes",
                reason: "route covers a local address",
            }));
        }
        if self
            .peering_routes
            .iter()
            .any(|peer| self.routes.iter().any(|main| main.overlaps(peer)))
        {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "owned peering routes",
                reason: "route overlaps main route",
            }));
        }
        // 转发与 NAT 只属于网关角色：没有转发就没有可伪装的流量。
        if !self.masquerade.is_empty() && !self.forward {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "owned masquerade routes",
                reason: "forwarding is disabled",
            }));
        }
        Ok(())
    }
}

/// Pure difference between the last completed state and one desired version.
struct Delta {
    stale_routes: Vec<CidrPrefix>,
    stale_addresses: Vec<IpAddr>,
    new_addresses: Vec<IpAddr>,
    new_routes: Vec<CidrPrefix>,
}

fn delta(addresses: &BTreeSet<IpAddr>, routes: &BTreeSet<CidrPrefix>, desired: &Desired) -> Delta {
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
        resource: Box<crate::host::resource::Resource>,
        deadline: Instant,
    },
}

/// The content of one accepted version, kept only to refuse a same-version rewrite.
#[derive(Clone, PartialEq, Eq)]
struct Pinned {
    addresses: BTreeSet<IpAddr>,
    routes: BTreeSet<CidrPrefix>,
    peering_routes: BTreeSet<CidrPrefix>,
    peering_sources: BTreeSet<CidrPrefix>,
    masquerade: BTreeSet<CidrPrefix>,
    forward: bool,
}

impl Pinned {
    fn matches(&self, desired: &Desired) -> bool {
        self.addresses == desired.addresses
            && self.routes == desired.routes
            && self.peering_routes == desired.peering_routes
            && self.peering_sources == desired.peering_sources
            && self.masquerade == desired.masquerade
            && self.forward == desired.forward
    }
}

pub struct Routes {
    context: Context,
    interface: String,
    version: Option<u64>,
    accepted: Option<(u64, Pinned)>,
    addresses: BTreeSet<IpAddr>,
    routes: BTreeSet<CidrPrefix>,
    peering_routes: BTreeSet<CidrPrefix>,
    peering_sources: BTreeSet<CidrPrefix>,
    /// Prefixes currently masqueraded; empty unless this instance is a gateway.
    masquerade: BTreeSet<CidrPrefix>,
    /// Whether the accepted version asks the kernel to forward. Forwarding is never turned back
    /// off, so this records the intent of the last applied version, not a kernel value.
    forward: bool,
}

impl Routes {
    /// `interface` must be the constant TUN name; `pid`/`inode` are re-verified per operation.
    pub fn new(pid: u32, inode: u64, interface: &str) -> Result<Self> {
        check_interface(interface)?;
        Ok(Self {
            context: Context::Owned { pid, inode },
            interface: interface.to_owned(),
            version: None,
            accepted: None,
            addresses: BTreeSet::new(),
            routes: BTreeSet::new(),
            peering_routes: BTreeSet::new(),
            peering_sources: BTreeSet::new(),
            masquerade: BTreeSet::new(),
            forward: false,
        })
    }

    pub fn host(resource: crate::host::resource::Resource) -> Self {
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
            peering_routes: BTreeSet::new(),
            peering_sources: BTreeSet::new(),
            masquerade: BTreeSet::new(),
            forward: false,
        }
    }

    pub fn peering_table(&self) -> Option<u32> {
        match &self.context {
            Context::Host { resource, .. } => resource.peering_table(),
            Context::Owned { .. } => None,
        }
    }

    /// 内核版本只随最终安装内容变化，与逻辑视图版本分别确认。
    pub fn assign_host_version(&self, desired: &mut Desired) -> Result<()> {
        desired.version = match &self.accepted {
            Some((version, pinned)) if pinned.matches(desired) => *version,
            Some((version, _)) => version
                .checked_add(1)
                .ok_or(Error::Host(HostError::HostRoutesVersionExhausted))?,
            None => 1,
        };
        Ok(())
    }

    /// Host requests share one deadline, including validation and every kernel operation.
    pub fn apply_host(&mut self, desired: &Desired, endpoints: &BTreeSet<IpAddr>, deadline: Instant) -> Result<()> {
        self.apply_host_with_pools(desired, &BTreeSet::new(), endpoints, deadline)
    }

    pub fn apply_host_with_pools(
        &mut self,
        desired: &Desired,
        pools: &BTreeSet<CidrPrefix>,
        endpoints: &BTreeSet<IpAddr>,
        deadline: Instant,
    ) -> Result<()> {
        desired.validate_with_pools(pools)?;
        if self
            .accepted
            .as_ref()
            .is_some_and(|(version, _)| desired.version < *version)
        {
            return Err(Error::Host(HostError::HostRoutesStaleVersion));
        }
        let Context::Host {
            resource,
            deadline: current,
        } = &mut self.context
        else {
            return Err(Error::Host(HostError::HostRoutesContextRequired));
        };
        resource.validate(
            pools,
            &desired.addresses,
            &desired.routes,
            &desired.peering_routes,
            &desired.peering_sources,
            &desired.masquerade,
            desired.forward,
            endpoints,
            deadline,
        )?;
        *current = deadline;
        self.apply_validated(desired)
    }

    pub fn fence_host(&mut self, deadline: Instant) -> Result<()> {
        let Context::Host {
            resource,
            deadline: current,
        } = &mut self.context
        else {
            return Err(Error::Host(HostError::HostRoutesContextRequired));
        };
        resource.check()?;
        *current = deadline;
        self.fence()
    }

    pub fn check_host_device(&self) -> Result<()> {
        match &self.context {
            Context::Host { resource, .. } => resource.check(),
            Context::Owned { .. } => Err(Error::Host(HostError::HostRoutesContextRequired)),
        }
    }

    pub fn close_host(&mut self) -> Result<()> {
        match &mut self.context {
            Context::Host { resource, .. } => resource.close(),
            Context::Owned { .. } => Err(Error::Host(HostError::HostRoutesContextRequired)),
        }
    }

    pub fn host_check(&self, endpoints: &BTreeSet<IpAddr>) -> Result<crate::host::resource::MaterializedCheck> {
        let Context::Host { resource, .. } = &self.context else {
            return Err(Error::Host(HostError::HostRoutesContextRequired));
        };
        Ok(resource.materialized_check(
            &self.addresses,
            &self.routes,
            &self.peering_routes,
            &self.masquerade,
            endpoints,
        ))
    }

    /// Version of the last fully applied state; a failed `apply` never advances it.
    pub fn version(&self) -> Option<u64> {
        self.version
    }

    /// 显式宿主授权与有效治理池的交集。两个 CIDR 相交时，交集必为其中较小的一段。
    pub fn host_pool_routes(
        &self,
        pools: impl Iterator<Item = CidrPrefix>,
        blocked: BTreeSet<CidrPrefix>,
        safe: impl Fn(CidrPrefix) -> bool,
    ) -> BTreeSet<CidrPrefix> {
        let Context::Host { resource, .. } = &self.context else {
            return BTreeSet::new();
        };
        let grants = resource.pool_grants();
        let blocked = crate::host::policy::disjoint(blocked);
        crate::host::policy::pool_routes(&grants, pools, |p| {
            !crate::host::policy::overlaps(&blocked, p) && safe(p)
        })
    }

    /// 当前宿主实例是否允许将此前缀引流到其 TUN。
    pub fn host_route_permitted(&self, prefix: CidrPrefix) -> bool {
        match &self.context {
            Context::Host { resource, .. } => resource.allows_route(prefix),
            Context::Owned { .. } => false,
        }
    }

    /// Converges the owned namespace to `desired`: withdraw stale routes, then stale addresses,
    /// then install new addresses, then new routes, then the gateway state. Each successful `ip`
    /// call updates the completed set immediately, so a failed call leaves the state at what the
    /// kernel accepted and retrying the same version resumes instead of replaying.
    pub fn apply(&mut self, desired: &Desired) -> Result<()> {
        desired.validate()?;
        self.apply_validated(desired)
    }

    fn apply_validated(&mut self, desired: &Desired) -> Result<()> {
        self.check_version(desired)?;
        let host = matches!(&self.context, Context::Host { .. });
        if !host && (!desired.peering_routes.is_empty() || !desired.peering_sources.is_empty()) {
            return Err(Error::Host(HostError::PolicyRoutingUnconfigured));
        }
        if self.version == Some(desired.version)
            && self.addresses == desired.addresses
            && self.routes == desired.routes
            && self.peering_routes == desired.peering_routes
            && self.peering_sources == desired.peering_sources
            && self.masquerade == desired.masquerade
            && self.forward == desired.forward
        {
            return Ok(());
        }
        // A down link silently drops every packet these routes would steer.
        self.link_up()?;
        let delta = delta(&self.addresses, &self.routes, desired);
        for prefix in delta.stale_routes {
            self.route(false, prefix)?;
        }
        for address in delta.stale_addresses {
            self.address(false, address)?;
        }
        for address in delta.new_addresses {
            self.address(true, address)?;
        }
        for prefix in delta.new_routes {
            self.route(true, prefix)?;
        }
        if host
            && (!self.peering_routes.is_empty()
                || !desired.peering_routes.is_empty()
                || !self.peering_sources.is_empty()
                || !desired.peering_sources.is_empty())
        {
            let table = self
                .peering_table()
                .ok_or(Error::Host(HostError::PolicyRoutingUnconfigured))?;
            for prefix in self
                .peering_routes
                .iter()
                .filter(|prefix| !desired.peering_routes.contains(prefix))
                .copied()
                .collect::<Vec<_>>()
            {
                self.policy_route(false, prefix, table)?;
            }
            for prefix in desired
                .peering_routes
                .iter()
                .filter(|prefix| !self.peering_routes.contains(prefix))
                .copied()
                .collect::<Vec<_>>()
            {
                self.policy_route(true, prefix, table)?;
            }
            let Context::Host { resource, deadline } = &mut self.context else {
                unreachable!("checked above");
            };
            resource.sync_peering_rules(&desired.peering_sources, &desired.peering_routes, *deadline)?;
        }
        self.gateway(desired.forward, &desired.masquerade)?;
        self.peering_sources = desired.peering_sources.clone();
        self.version = Some(desired.version);
        self.accepted = Some((
            desired.version,
            Pinned {
                addresses: desired.addresses.clone(),
                routes: desired.routes.clone(),
                peering_routes: desired.peering_routes.clone(),
                peering_sources: desired.peering_sources.clone(),
                masquerade: desired.masquerade.clone(),
                forward: desired.forward,
            },
        ));
        Ok(())
    }

    /// Fail-closed fencing is not a newly materialized version; old accepted content stays pinned.
    ///
    /// Masquerade is withdrawn together with the routes it serves. Kernel forwarding is not
    /// turned back off: other local services may rely on it, and the decision not to restore a
    /// previous value is documented rather than silently applied.
    pub fn fence(&mut self) -> Result<()> {
        if let Context::Host { resource, deadline } = &mut self.context {
            resource.sync_peering_rules(&BTreeSet::new(), &BTreeSet::new(), *deadline)?;
        }
        let table = self.peering_table();
        for prefix in self.peering_routes.iter().copied().collect::<Vec<_>>() {
            self.policy_route(
                false,
                prefix,
                table.ok_or(Error::Host(HostError::PolicyRoutingUnconfigured))?,
            )?;
        }
        for prefix in self.routes.iter().copied().collect::<Vec<_>>() {
            self.route(false, prefix)?;
        }
        for address in self.addresses.iter().copied().collect::<Vec<_>>() {
            self.address(false, address)?;
        }
        self.peering_sources.clear();
        self.gateway(false, &BTreeSet::new())?;
        self.version = None;
        Ok(())
    }

    /// A successful version cannot later refer to different content.
    fn check_version(&self, desired: &Desired) -> Result<()> {
        match &self.accepted {
            Some((version, pinned)) if *version == desired.version && !pinned.matches(desired) => {
                Err(Error::Host(HostError::OwnedRoutesVersionConflict))
            }
            _ => Ok(()),
        }
    }

    fn link_up(&self) -> Result<()> {
        self.ip(
            HostError::OwnedIpLinkUp,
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
                HostError::OwnedIpAddressAdd
            } else {
                HostError::OwnedIpAddressDel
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

    /// 一条前缀一条 `ip route`。主机前缀的 argv 与既有的 `10.0.0.1/32 dev bee0` 逐字相同。
    fn route(&mut self, add: bool, prefix: CidrPrefix) -> Result<()> {
        let text = prefix.to_string();
        let args = command(&[
            family(prefix.addr()),
            "route",
            if add { "add" } else { "del" },
            text.as_str(),
            "dev",
            self.interface.as_str(),
        ]);
        self.route_args(add, prefix, args)
    }

    fn policy_route(&mut self, add: bool, prefix: CidrPrefix, table: u32) -> Result<()> {
        let text = prefix.to_string();
        let table = table.to_string();
        let protocol = PEERING_RULE_PROTOCOL.to_string();
        let args = command(&[
            family(prefix.addr()),
            "route",
            if add { "add" } else { "del" },
            text.as_str(),
            "dev",
            self.interface.as_str(),
            "table",
            table.as_str(),
            "protocol",
            protocol.as_str(),
        ]);
        let kind = if add {
            HostError::OwnedIpRouteAdd
        } else {
            HostError::OwnedIpRouteDel
        };
        self.ip(kind, args)?;
        if add {
            self.peering_routes.insert(prefix);
        } else {
            self.peering_routes.remove(&prefix);
        }
        Ok(())
    }

    fn route_args(&mut self, add: bool, prefix: CidrPrefix, args: Vec<String>) -> Result<()> {
        self.ip(
            if add {
                HostError::OwnedIpRouteAdd
            } else {
                HostError::OwnedIpRouteDel
            },
            args,
        )?;
        if add {
            self.routes.insert(prefix);
        } else {
            self.routes.remove(&prefix);
        }
        Ok(())
    }

    /// Forwarding and masquerade, the gateway half of one version.
    ///
    /// Both are host-mode only: an owned experimental namespace is not a gateway role and has no
    /// delegated authority to write sysctls or a NAT table, so asking for either is refused
    /// loudly instead of being skipped.
    fn gateway(&mut self, forward: bool, masquerade: &BTreeSet<CidrPrefix>) -> Result<()> {
        let Context::Host { resource, deadline } = &mut self.context else {
            // 撤除（fence）在自有命名空间里是无操作：这里从来没有安装过转发或 NAT。
            if !forward && masquerade.is_empty() {
                return Ok(());
            }
            return Err(Error::Host(HostError::GatewayRequiresHostMode));
        };
        resource.sync_gateway(forward, masquerade, *deadline)?;
        self.forward = forward;
        self.masquerade = masquerade.clone();
        Ok(())
    }

    /// One operation, its own owned-namespace re-verification, its own bounded child.
    fn ip(&self, kind: HostError, args: Vec<String>) -> Result<()> {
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
fn run(kind: HostError, args: &[String]) -> Result<()> {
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
                Err(Error::Host(kind))
            };
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::Host(HostError::OwnedIpTimeout));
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
            !(address.is_unspecified() || address.is_loopback() || address.is_multicast() || address.is_broadcast())
        }
        IpAddr::V6(address) => address.octets()[0] & 0xfe == 0xfc,
    }
}

fn check_interface(interface: &str) -> Result<()> {
    // Narrower than the TUN name check: only letters, digits and `_`, so no argument can look like
    // an option, a namespace name or a shell word.
    let bytes = interface.as_bytes();
    let valid =
        (1..=NAME_MAX).contains(&bytes.len()) && bytes.iter().all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_');
    if valid {
        Ok(())
    } else {
        Err(Error::Host(HostError::TunName))
    }
}

#[cfg(test)]
mod tests;
