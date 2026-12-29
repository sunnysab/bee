//! 当前 namespace 中的独占 TUN 及宿主路由执行。
//!
//! 创建前订阅链路通知，后续操作按 netns、设备名称、ifindex 核对归属。路由冲突检查覆盖
//! 所有未带 Bee 私有表协议标记的路由；所有命令执行固定的已验证文件，并共享本次应用的期限。

use super::nat::{self, Ownership};
use super::policy::{Coexist, Config, MAX_PEERING_RULES, PEERING_RULE_PROTOCOL, PeeringRouting, Prefix, parse_mark};
use bee_core::{Error, HostError, Result, routing::CidrPrefix};
use bee_interface::{AddressInfo, RouteInfo};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{ErrorKind, Read},
    net::IpAddr,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio},
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

use bee_core::encoding::hex;

/// `IFNAMSIZ` including the NUL. A local value instead of a `libc` constant: this is a number,
/// not a layout, and the repo already keeps ABI values like this local.
const IF_NAME_MAX: usize = 16;
/// `RTMGRP_LINK` from `uapi/linux/rtnetlink.h`: only link add/remove notifications.
const RTMGRP_LINK: u32 = 0x1;
/// Netlink message types this module must recognise. Anything else is an anomaly.
const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLMSG_OVERRUN: u16 = 4;
const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
/// `struct nlmsghdr` is 16 bytes and `struct ifinfomsg` is 16 bytes in the Linux UAPI.
const NLMSG_HEADER: usize = 16;
const IFINFOMSG: usize = 16;
/// A datagram larger than this is refused instead of being parsed as if complete.
const WATCH_BUFFER: usize = 32 * 1024;
/// Upper bound for one `ip -j` stdout snapshot. Larger output is killed, reaped and refused.
const SNAPSHOT_LIMIT: usize = 1 << 20;
const POLL: Duration = Duration::from_millis(5);
/// One procfs switch each. Written as text (`1\n`) and never read back for a decision, only to
/// skip a redundant write.
const FORWARD_V4: &str = "/proc/sys/net/ipv4/ip_forward";
const FORWARD_V6: &str = "/proc/sys/net/ipv6/conf/all/forwarding";

/// One exact local link and the policy that bounds what may be installed on it.
pub struct Resource {
    name: String,
    index: u32,
    /// `(st_dev, st_ino)` of `/proc/thread-self/ns/net` at creation time.
    netns: (u64, u64),
    /// `RTMGRP_LINK` subscription opened before the interface, never re-created.
    watcher: OwnedFd,
    /// The verified `ip` object pinned by the host policy. The path is only a way to reach this
    /// exact inode.
    pin: File,
    /// The verified `nft` object, pinned once so no replaced file or `PATH` entry can run.
    nft: File,
    config: Config,
    nat_marker: String,
    closed: bool,
    /// Only rules for which this instance saw `ip rule add` succeed.
    owned_rules: Vec<Rule>,
    /// Policy-routing rules created by this instance; cleanup removes only these.
    owned_policy_rules: BTreeSet<PeeringRule>,
    state: Mutex<State>,
}

impl std::fmt::Debug for Resource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Resource")
            .field("name", &self.name)
            .field("index", &self.index)
            .field("netns", &self.netns)
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
struct State {
    /// Set once and never cleared: the recorded object can no longer be trusted.
    dead: bool,
    /// The forwarding switches this instance wrote from `0` to `1`, by procfs path.
    ///
    /// Recorded per switch, not once: `enable_forwarding` writes v4 and then v6, and a v6 failure
    /// used to leave v4 already on with no way to learn that. Only a switch this instance actually
    /// enabled is restored on teardown; one the administrator had already enabled is left alone.
    forwarding_written: BTreeSet<&'static str>,
    /// The bounded sets of the last successful [`Resource::validate`], used to re-check an add
    /// against the same endpoint snapshot the conflict check ran with.
    accepted: Option<Accepted>,
}

#[derive(Debug, Clone)]
struct Accepted {
    pools: BTreeSet<CidrPrefix>,
    addresses: BTreeSet<IpAddr>,
    routes: BTreeSet<CidrPrefix>,
    peering_routes: BTreeSet<CidrPrefix>,
    masquerade: BTreeSet<CidrPrefix>,
    forward: bool,
    endpoints: BTreeSet<IpAddr>,
}

/// Current foreign host state, reduced to what can conflict with a host route or address.
/// Objects owned by the recorded interface are filtered out while parsing, never here.
#[derive(Debug, Default)]
struct Observation {
    /// Local addresses of every other interface.
    local: BTreeSet<IpAddr>,
    /// Every non-default prefix in any table that captures traffic and does not belong to the
    /// recorded interface.
    routes: Vec<(IpAddr, u8)>,
    /// Routing table IDs holding at least one route owned by another interface.
    tables: BTreeSet<u32>,
}

#[derive(Debug, Clone)]
struct Snapshot {
    links: Vec<LinkSnapshot>,
    v4: Vec<RouteInfo>,
    v6: Vec<RouteInfo>,
}

#[derive(Debug, Clone)]
struct LinkSnapshot {
    index: u32,
    name: String,
    addresses: Vec<AddressInfo>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RouteKind {
    Unicast,
    Local,
    Broadcast,
    Anycast,
    Multicast,
    Blackhole,
    Unreachable,
    Prohibit,
    Throw,
    Nat,
}

impl RouteKind {
    fn from_code(code: u8) -> Result<Self> {
        Ok(match code {
            1 => Self::Unicast,
            2 => Self::Local,
            3 => Self::Broadcast,
            4 => Self::Anycast,
            5 => Self::Multicast,
            6 => Self::Blackhole,
            7 => Self::Unreachable,
            8 => Self::Prohibit,
            9 => Self::Throw,
            10 => Self::Nat,
            _ => return Err(Error::Host(HostError::SnapshotMalformed)),
        })
    }

    fn address_derived(self) -> bool {
        matches!(self, Self::Local | Self::Broadcast | Self::Anycast | Self::Nat)
    }

    fn forwarding(self) -> bool {
        matches!(
            self,
            Self::Unicast | Self::Multicast | Self::Blackhole | Self::Unreachable | Self::Prohibit | Self::Throw
        )
    }
}

/// 与宿主资源的可变状态分离，供后台线程核对一次已安装的内容。
pub struct MaterializedCheck {
    pools: BTreeSet<CidrPrefix>,
    gateway: super::guest::GatewayRoutes,
    index: u32,
    name: String,
    addresses: BTreeSet<IpAddr>,
    routes: BTreeSet<CidrPrefix>,
    peering_routes: BTreeSet<CidrPrefix>,
    peering_table: Option<u32>,
    masquerade: BTreeSet<CidrPrefix>,
    endpoints: BTreeSet<IpAddr>,
}

impl MaterializedCheck {
    #[doc(hidden)]
    pub fn test_empty() -> Self {
        Self {
            pools: BTreeSet::new(),
            gateway: Default::default(),
            index: 0,
            name: "test".to_owned(),
            addresses: BTreeSet::new(),
            routes: BTreeSet::new(),
            peering_routes: BTreeSet::new(),
            peering_table: None,
            masquerade: BTreeSet::new(),
            endpoints: BTreeSet::new(),
        }
    }

    #[doc(hidden)]
    pub fn test_conflict() -> Self {
        let address = IpAddr::from([192, 0, 2, 1]);
        let mut check = Self::test_empty();
        check.addresses.insert(address);
        check.endpoints.insert(address);
        check
    }

    pub fn run(self, deadline: Instant) -> Result<bool> {
        let (snapshot, observation) = Snapshot::member(
            deadline,
            self.index,
            &self.name,
            &self.gateway,
            &self.pools,
            &self.addresses,
        )?;
        conflicts(
            &observation,
            &self.addresses,
            &self.routes,
            &self.masquerade,
            &self.endpoints,
        )?;
        conflicts_peering(
            &observation,
            &self.addresses,
            &self.peering_routes,
            &self.endpoints,
            self.peering_table,
        )?;
        snapshot.contains(
            self.index,
            &self.name,
            &self.addresses,
            &self.routes,
            &self.peering_routes,
            self.peering_table,
        )
    }
}

fn matches_return(row: &Value, device: &str, source: Option<IpAddr>, metric: u32) -> bool {
    row.get("dev").and_then(Value::as_str) == Some(device)
        && row.get("metric").and_then(Value::as_u64) == Some(u64::from(metric))
        && match (row.get("prefsrc"), source) {
            (None, None) => true,
            (Some(value), Some(ip)) => value.as_str().and_then(|s| s.parse::<IpAddr>().ok()) == Some(ip),
            _ => false,
        }
}

/// 仅在安装结果未知时核对该代的精确主表路由。不同 metric 的同目的路由不属于本次操作。
pub(super) fn return_installed(remote: IpAddr, entry: &super::guest::GatewayRoute) -> Result<bool> {
    entry.device.check()?;
    let deadline = Instant::now() + super::TIMEOUT;
    let family = if remote.is_ipv4() { "-4" } else { "-6" };
    let args = [
        "-j",
        "-N",
        family,
        "route",
        "show",
        "table",
        "main",
        "exact",
        &remote.to_string(),
    ]
    .map(str::to_owned);
    let rows = ip_json(&pin_ip()?, HostError::GuestTunLost, &args, deadline)?;
    let mut found = false;
    for row in rows.as_array().ok_or(Error::Host(HostError::SnapshotMalformed))? {
        if row.get("metric").and_then(Value::as_u64) != Some(u64::from(entry.metric)) {
            continue;
        }
        if found
            || row.get("dst").and_then(Value::as_str).and_then(|v| v.parse().ok()) != Some(remote)
            || row.get("protocol").and_then(Value::as_str).and_then(|v| v.parse().ok())
                != Some(super::guest::GUEST_PROTOCOL)
            || !matches_return(row, entry.device.name(), entry.source, entry.metric)
            || [
                "gateway",
                "via",
                "multipath",
                "nexthops",
                "nhid",
                "encap",
                "from",
                "tos",
            ]
            .iter()
            .any(|k| row.get(k).is_some())
        {
            return Err(Error::Host(HostError::RouteConflict));
        }
        found = true;
    }
    Ok(found)
}

impl Snapshot {
    fn member(
        deadline: Instant,
        index: u32,
        name: &str,
        gateway: &super::guest::GatewayRoutes,
        pools: &BTreeSet<CidrPrefix>,
        addresses: &BTreeSet<IpAddr>,
    ) -> Result<(Self, Observation)> {
        loop {
            let (revision, owned) = gateway.snapshot(deadline)?;
            let snapshot = Self::read(deadline, Some((index, name)))?;
            let mut observation = snapshot.foreign(index, name)?;
            let checked = snapshot.check_returns(&owned, pools, addresses, &mut observation, deadline);
            if gateway.current(revision, deadline)? {
                checked?;
                return Ok((snapshot, observation));
            }
        }
    }

    fn check_returns(
        &self,
        owned: &BTreeMap<IpAddr, super::guest::GatewayRoute>,
        pools: &BTreeSet<CidrPrefix>,
        addresses: &BTreeSet<IpAddr>,
        observation: &mut Observation,
        deadline: Instant,
    ) -> Result<()> {
        if owned.is_empty() {
            return Ok(());
        }
        let mut found = BTreeSet::new();
        let mut returns = BTreeSet::new();
        let mut checked = BTreeSet::new();
        for route in self.v4.iter().chain(&self.v6) {
            let ip = route.destination;
            let Some(entry) = owned.get(&ip) else { continue };
            if route.table != 254 || route.prefix_len != if ip.is_ipv4() { 32 } else { 128 } {
                continue;
            }
            if !found.insert(ip)
                || addresses.contains(&ip)
                || route.protocol != super::guest::GUEST_PROTOCOL
                || installed_route(route, entry.device.index(), ip.is_ipv6())?.is_none()
            {
                return Err(Error::Host(HostError::RouteConflict));
            }
            if checked.insert(entry.device.index()) {
                entry.device.check()?;
            }
            if super::policy::covers(pools, route_destination(route, ip.is_ipv6())?) {
                returns.insert((ip, route.prefix_len));
            }
        }
        if found.len() != owned.len() {
            return Err(Error::Host(HostError::GuestTunLost));
        }
        // RouteInfo 不包含 RTA_PREFSRC 和 metric。按族批量读取主表，复核实际源和安装代次。
        let pin = pin_ip()?;
        for (v6, family) in [(false, "-4"), (true, "-6")] {
            if !owned.keys().any(|ip| ip.is_ipv6() == v6) {
                continue;
            }
            let args = [
                "-j",
                "-N",
                family,
                "route",
                "show",
                "table",
                "main",
                "proto",
                &super::guest::GUEST_PROTOCOL.to_string(),
            ]
            .map(str::to_owned);
            let rows = ip_json(&pin, HostError::GuestTunLost, &args, deadline)?;
            for row in rows.as_array().ok_or(Error::Host(HostError::SnapshotMalformed))? {
                let Some(ip) = row
                    .get("dst")
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<IpAddr>().ok())
                else {
                    continue;
                };
                let Some(entry) = owned.get(&ip) else { continue };
                if !found.remove(&ip) || !matches_return(row, entry.device.name(), entry.source, entry.metric) {
                    return Err(Error::Host(HostError::RouteConflict));
                }
            }
        }
        if !found.is_empty() {
            return Err(Error::Host(HostError::GuestTunLost));
        }
        observation.routes.retain(|prefix| !returns.remove(prefix));
        Ok(())
    }

    fn read(deadline: Instant, owned: Option<(u32, &str)>) -> Result<Self> {
        let addresses = bee_interface::addresses(deadline)?;
        let mut links = std::collections::BTreeMap::<u32, LinkSnapshot>::new();
        if let Some((index, name)) = owned {
            links.insert(
                index,
                LinkSnapshot {
                    index,
                    name: name.to_owned(),
                    addresses: Vec::new(),
                },
            );
        }
        for address in addresses {
            let link = match links.entry(address.index) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let name = name_of(address.index)?;
                    entry.insert(LinkSnapshot {
                        index: address.index,
                        name,
                        addresses: Vec::new(),
                    })
                }
            };
            link.addresses.push(address);
        }
        let routes = |family| -> Result<Vec<RouteInfo>> {
            let mut entries = Vec::new();
            for route in bee_interface::routes(family, deadline)? {
                route_kind(&route)?;
                route_destination(&route, matches!(family, bee_interface::AddressFamily::Ipv6))?;
                entries.push(route);
            }
            Ok(entries)
        };
        Ok(Self {
            links: links.into_values().collect(),
            v4: routes(bee_interface::AddressFamily::Ipv4)?,
            v6: routes(bee_interface::AddressFamily::Ipv6)?,
        })
    }

    fn foreign(&self, index: u32, interface: &str) -> Result<Observation> {
        let ours = (!interface.is_empty()).then_some(index);
        let mut routes = routes_of(ours, &self.v4, false)?;
        routes.extend(routes_of(ours, &self.v6, true)?);
        let mut tables = BTreeSet::new();
        tables_of(ours, &self.v4, &mut tables)?;
        tables_of(ours, &self.v6, &mut tables)?;
        Ok(Observation {
            local: addresses_of(index, &self.links)?,
            routes,
            tables,
        })
    }

    fn contains(
        &self,
        index: u32,
        interface: &str,
        addresses: &BTreeSet<IpAddr>,
        routes: &BTreeSet<CidrPrefix>,
        peering_routes: &BTreeSet<CidrPrefix>,
        peering_table: Option<u32>,
    ) -> Result<bool> {
        let Some(link) = self
            .links
            .iter()
            .find(|link| link.index == index && link.name == interface)
        else {
            return Ok(false);
        };
        let mut installed_addresses = BTreeSet::new();
        for address in &link.addresses {
            let width = if address.ip.is_ipv4() { 32 } else { 128 };
            if address.prefix_len == width && !address.flags.tentative && !address.flags.duplicate {
                installed_addresses.insert(address.ip);
            }
        }
        if !addresses.is_subset(&installed_addresses) {
            return Ok(false);
        }
        let mut installed_routes = BTreeSet::new();
        let mut installed_peering_routes = BTreeSet::new();
        for (routes, ipv6) in [(&self.v4, false), (&self.v6, true)] {
            for route in routes {
                if route.interface == Some(index) && route.table == 254 && route_destination(route, ipv6)?.routable() {
                    let Some(prefix) = installed_route(route, index, ipv6)? else {
                        return Ok(false);
                    };
                    if !installed_routes.insert(prefix) {
                        return Ok(false);
                    }
                }
                if let Some(table) = peering_table
                    && let Some(prefix) = installed_route_in_table(route, index, ipv6, table)?
                {
                    installed_peering_routes.insert(prefix);
                }
            }
        }
        Ok(routes == &installed_routes && peering_routes == &installed_peering_routes)
    }
}

/// 确认主表中的精确直连路由；同名前缀在其他表或通过其他下一跳不算已安装。
fn route_kind(route: &RouteInfo) -> Result<RouteKind> {
    RouteKind::from_code(route.kind)
}

fn route_flags(route: &RouteInfo) -> bool {
    route.has_gateway
        || route.has_via
        || route.has_multipath
        || route.has_nhid
        || route.has_encap
        || route.has_source
        || route.has_tos
}

fn route_destination(route: &RouteInfo, ipv6: bool) -> Result<CidrPrefix> {
    if route.destination.is_ipv6() != ipv6 {
        return Err(Error::Host(HostError::SnapshotMalformed));
    }
    CidrPrefix::new(route.destination, route.prefix_len).map_err(|_| Error::Host(HostError::SnapshotMalformed))
}

/// 确认主表中的精确直连路由；同名前缀在其他表或通过其他下一跳不算已安装。
fn installed_route(route: &RouteInfo, index: u32, ipv6: bool) -> Result<Option<CidrPrefix>> {
    if route.interface != Some(index)
        || u16::from(route.protocol) == PEERING_RULE_PROTOCOL
        || route.table != 254
        || route_kind(route)? != RouteKind::Unicast
        || route_flags(route)
    {
        return Ok(None);
    }
    Ok(Some(route_destination(route, ipv6)?))
}

/// 确认私有策略表中的精确直连路由。
fn installed_route_in_table(route: &RouteInfo, index: u32, ipv6: bool, table: u32) -> Result<Option<CidrPrefix>> {
    if route.interface != Some(index)
        || route.table != table
        || u16::from(route.protocol) != PEERING_RULE_PROTOCOL
        || route_kind(route)? != RouteKind::Unicast
        || route_flags(route)
    {
        return Ok(None);
    }
    Ok(Some(route_destination(route, ipv6)?))
}

/// 收集非本接口路由占用的表号；用于拒绝策略表与外部主机配置共用。
fn tables_of(ours: Option<u32>, routes: &[RouteInfo], tables: &mut BTreeSet<u32>) -> Result<()> {
    for route in routes {
        if ours.is_some_and(|index| route.interface == Some(index)) {
            continue;
        }
        tables.insert(route.table);
    }
    Ok(())
}

pub fn check_guest_binding(
    config: &Config,
    addresses: &BTreeSet<IpAddr>,
    routes: &BTreeSet<CidrPrefix>,
    endpoints: &BTreeSet<IpAddr>,
    deadline: Instant,
) -> Result<()> {
    let snapshot = Snapshot::read(deadline, None)?;
    check_guest_snapshot(&snapshot, config, addresses, routes, endpoints)
}

fn check_guest_snapshot(
    snapshot: &Snapshot,
    config: &Config,
    addresses: &BTreeSet<IpAddr>,
    routes: &BTreeSet<CidrPrefix>,
    endpoints: &BTreeSet<IpAddr>,
) -> Result<()> {
    config.check_guest_addresses(addresses.iter().copied().chain(routes.iter().map(CidrPrefix::addr)))?;
    // 校验新绑定时连 Guest TUN 上已有的地址及路由也计入冲突检查。
    conflicts(
        &snapshot.foreign(0, "")?,
        addresses,
        routes,
        &BTreeSet::new(),
        endpoints,
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rule {
    selector: Coexist,
    destination: Prefix,
}

impl Rule {
    fn mark(self) -> String {
        format!("{:#x}/{:#x}", self.selector.fwmark, self.selector.mask)
    }

    fn args(self, action: &str) -> Vec<String> {
        [
            family_of(self.destination),
            "rule",
            action,
            "pref",
            &self.selector.priority.to_string(),
            "fwmark",
            &self.mark(),
            "to",
            &self.destination.to_string(),
            "prohibit",
        ]
        .map(str::to_owned)
        .to_vec()
    }
}

fn family_of(prefix: Prefix) -> &'static str {
    if prefix.address.is_ipv4() { "-4" } else { "-6" }
}

fn rules(config: &Config, family: &str) -> impl Iterator<Item = Rule> {
    config.coexist.iter().flat_map(move |&selector| {
        config
            .allowed_prefixes
            .iter()
            .copied()
            .filter(move |&destination| family_of(destination) == family)
            .map(move |destination| Rule { selector, destination })
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PeeringSelector {
    Source(CidrPrefix),
    Destination(CidrPrefix),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PeeringRule {
    priority: u32,
    selector: PeeringSelector,
    table: u32,
    suppress_prefixlen: Option<u8>,
}

impl PeeringRule {
    fn family(&self) -> &'static str {
        let prefix = match self.selector {
            PeeringSelector::Source(prefix) | PeeringSelector::Destination(prefix) => prefix,
        };
        family_of_addr(prefix.addr())
    }

    fn args(&self, action: &str) -> Vec<String> {
        let (selector, prefix) = match self.selector {
            PeeringSelector::Source(prefix) => ("from", prefix),
            PeeringSelector::Destination(prefix) => ("to", prefix),
        };
        let mut args: Vec<String> = [
            self.family(),
            "rule",
            action,
            "pref",
            &self.priority.to_string(),
            selector,
            &prefix.to_string(),
            "lookup",
        ]
        .map(str::to_owned)
        .to_vec();
        if let Some(suppress) = self.suppress_prefixlen {
            args.extend(["main", "suppress_prefixlength", &suppress.to_string()].map(str::to_owned));
        } else {
            args.push(self.table.to_string());
        }
        args.extend(["protocol", &PEERING_RULE_PROTOCOL.to_string()].map(str::to_owned));
        args
    }
}

fn family_of_addr(address: IpAddr) -> &'static str {
    if address.is_ipv4() { "-4" } else { "-6" }
}

fn peering_rules(
    routing: PeeringRouting,
    sources: &BTreeSet<CidrPrefix>,
    imports: &BTreeSet<CidrPrefix>,
) -> BTreeSet<PeeringRule> {
    let mut rules = BTreeSet::new();
    for (index, prefix) in sources.iter().copied().enumerate() {
        rules.insert(PeeringRule {
            priority: routing.source_priority + index as u32,
            selector: PeeringSelector::Source(prefix),
            table: routing.table,
            suppress_prefixlen: None,
        });
    }
    for (index, prefix) in imports.iter().copied().enumerate() {
        let priority = routing.fallback_priority + (index as u32) * 2;
        rules.insert(PeeringRule {
            priority,
            selector: PeeringSelector::Destination(prefix),
            table: 254,
            suppress_prefixlen: Some(0),
        });
        rules.insert(PeeringRule {
            priority: priority + 1,
            selector: PeeringSelector::Destination(prefix),
            table: routing.table,
            suppress_prefixlen: None,
        });
    }
    rules
}

impl Resource {
    pub fn index(&self) -> u32 {
        self.index
    }

    pub fn peering_table(&self) -> Option<u32> {
        self.config.peering_table()
    }

    /// 创建同一进程持有的 TUN；不创建其他 Bee 进程。
    pub fn create(config: Config, mtu: usize, deadline: Instant) -> Result<(Self, crate::tun::Tun)> {
        require_tool_net_admin()?;
        let watcher = watch()?;
        let pin = pin_ip()?;
        let nft = pin_nft()?;
        let nat_marker = format!("bee-nat-v1-{}", hex(&bee_core::random::<16>()?));
        let name = config.tun_name.clone();
        // The namespace recorded below must be the one the device was created in, so a change
        // around the creation is refused rather than attributed to the wrong namespace.
        let before = netns()?;
        // 自动协商仅在内核不支持 GSO 时回退。
        let (file, vnet) = match config.tun_gso {
            Some(false) => (crate::tun::create_exclusive_with_mtu(&name, false, mtu)?, false),
            Some(true) => (crate::tun::create_exclusive_with_mtu(&name, true, mtu)?, true),
            None => match crate::tun::create_exclusive_with_mtu(&name, true, mtu) {
                Ok(file) => (file, true),
                Err(error) if crate::tun::unsupported_offload(&error) => {
                    (crate::tun::create_exclusive_with_mtu(&name, false, mtu)?, false)
                }
                Err(error) => return Err(error.into()),
            },
        };
        let namespace = netns()?;
        if before != namespace {
            return Err(Error::Host(HostError::NamespaceChanged));
        }
        let index = index_of(&name)?;
        if name_of(index)? != name {
            return Err(Error::Host(HostError::TunName));
        }
        let mut resource = Self {
            name,
            index,
            netns: namespace,
            watcher,
            pin,
            nft,
            config,
            nat_marker,
            closed: false,
            owned_rules: Vec::new(),
            owned_policy_rules: BTreeSet::new(),
            state: Mutex::new(State::default()),
        };
        resource.check()?;
        if resource.nat_ownership(deadline).inspect_err(|error| {
            if matches!(error, Error::Host(HostError::NatList)) {
                eprintln!("HOST_NAT_LIST: nft must be able to list tables in the current netns; verify inherited CAP_NET_ADMIN and the namespace permissions");
            }
        })? != Ownership::Absent {
            eprintln!("HOST_NAT_FOREIGN: inet bee_nat has no ownership proof for this instance. Recreate the instance-owned netns after an unclean exit, or in a persistent netns verify the previous instance's table marker and ownership before removing its rules and reviewing forwarding settings. Leave external rules unchanged.");
            return Err(Error::Host(HostError::NatForeign));
        }
        let tun = crate::tun::Tun::from_owned_file(file, &resource.name, resource.index, vnet)?;
        resource.ensure_coexist(deadline)?;
        Ok((resource, tun))
    }

    fn ensure_coexist(&mut self, deadline: Instant) -> Result<()> {
        if self.config.coexist.is_empty() {
            return Ok(());
        }
        let mut missing = Vec::new();
        // Check both families before any write so a conflicting priority cannot cause a partial
        // install. Skip a family without configured prefixes.
        for family in ["-4", "-6"] {
            let desired: Vec<_> = rules(&self.config, family).collect();
            if desired.is_empty() {
                continue;
            }
            let snapshot = self.rule_snapshot(family, deadline)?;
            let existing = existing_rules(&desired, &snapshot)?;
            missing.extend(desired.into_iter().filter(|rule| !existing.contains(rule)));
        }
        for rule in missing {
            self.check()?;
            // `add` is exclusive. A failed command, including a concurrent duplicate, never
            // confers ownership, even if the same rule is observable afterwards.
            self.change_rule(rule, "add", HostError::IpRuleAdd, deadline)?;
            self.owned_rules.push(rule);
        }
        self.check()
    }

    /// 把当前策略规则集合收敛到 desired；只记录本实例成功添加过的规则。
    pub(crate) fn sync_peering_rules(
        &mut self,
        sources: &BTreeSet<CidrPrefix>,
        imports: &BTreeSet<CidrPrefix>,
        deadline: Instant,
    ) -> Result<()> {
        let Some(routing) = self.config.peering_routing else {
            if sources.is_empty() && imports.is_empty() && self.owned_policy_rules.is_empty() {
                return Ok(());
            }
            return Err(Error::Host(HostError::PolicyRoutingUnconfigured));
        };
        // 同一网络命名空间内的实例必须串行完成快照检查和写入，不能各自基于旧快照通过。
        let namespace = File::open("/proc/thread-self/ns/net")?;
        loop {
            match namespace.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(Error::Host(HostError::IpDeadline));
                    }
                    std::thread::sleep(POLL.min(remaining));
                }
                Err(std::fs::TryLockError::Error(error)) => return Err(error.into()),
            }
        }
        let desired = peering_rules(routing, sources, imports);
        let mut present = BTreeSet::new();
        // 先把两个地址族的当前规则都核对完，避免冲突发现时已经做了部分写入。
        for family in ["-4", "-6"] {
            let snapshot = self.rule_snapshot(family, deadline)?;
            check_peering_order(routing, sources, imports, family, &snapshot)?;
            let found = policy_rules_present(routing, &self.owned_policy_rules, family, &snapshot)?;
            present.extend(found);
        }
        let owned: Vec<_> = self
            .owned_policy_rules
            .iter()
            .filter(|rule| !desired.contains(*rule))
            .copied()
            .collect();
        for rule in owned {
            if present.contains(&rule) {
                self.change_policy_rule(rule, "del", HostError::IpRuleDel, deadline)?;
            }
            self.owned_policy_rules.remove(&rule);
        }
        let missing: Vec<_> = desired
            .iter()
            .filter(|rule| !present.contains(*rule))
            .copied()
            .collect();
        for rule in missing {
            self.change_policy_rule(rule, "add", HostError::IpRuleAdd, deadline)?;
            self.owned_policy_rules.insert(rule);
        }
        Ok(())
    }

    fn change_policy_rule(
        &self,
        rule: PeeringRule,
        operation: &str,
        error: HostError,
        deadline: Instant,
    ) -> Result<()> {
        let args = rule.args(operation);
        check_peering_rule_args(&self.config, &args)?;
        self.check()?;
        self.execute(error, &args, false, deadline).map(|_| ())
    }

    fn cleanup_policy_rules(&self, deadline: Instant) -> Result<()> {
        if self.owned_policy_rules.is_empty() {
            return Ok(());
        }
        for family in ["-4", "-6"] {
            let snapshot = self.rule_snapshot(family, deadline)?;
            let rules: Vec<_> = self
                .owned_policy_rules
                .iter()
                .filter(|rule| rule.family() == family)
                .copied()
                .collect();
            let found = present_policy_rules(&rules, family, &snapshot)?;
            for rule in rules.into_iter().filter(|rule| found.contains(rule)) {
                self.change_policy_rule(rule, "del", HostError::IpRuleDel, deadline)?;
            }
        }
        Ok(())
    }

    fn rule_snapshot(&self, family: &str, deadline: Instant) -> Result<RuleSnapshot> {
        let args = ["-j", family, "rule", "show"].map(str::to_owned);
        check_args(&self.config, &args, None)?;
        let value = self.read_json(HostError::IpRuleShow, &args, deadline)?;
        RuleSnapshot::parse(&value)
    }

    fn change_rule(&self, rule: Rule, operation: &str, error: HostError, deadline: Instant) -> Result<()> {
        let args = rule.args(operation);
        check_args(&self.config, &args, None)?;
        self.execute(error, &args, false, deadline).map(|_| ())
    }

    fn cleanup_rules(&self, family: &str, deadline: Instant) -> Result<()> {
        if netns()? != self.netns {
            return Err(Error::Host(HostError::NamespaceChanged));
        }
        let snapshot = self.rule_snapshot(family, deadline)?;
        let mut first_error = None;
        for selector in &self.config.coexist {
            let owned = self
                .owned_rules
                .iter()
                .copied()
                .filter(|rule| rule.selector == *selector && family_of(rule.destination) == family);
            if owned.clone().next().is_none() {
                continue;
            }
            let desired: Vec<_> = rules(&self.config, family)
                .filter(|rule| rule.selector == *selector)
                .collect();
            // The kernel's delete selector is not exact (e.g. a zero mark can act as a
            // wildcard). Refuse a priority with any unexpected rule, rather than risk deleting
            // a foreign rule there. A missing owned rule needs no deletion.
            match existing_rules(&desired, &snapshot) {
                Ok(existing) => {
                    for rule in owned.filter(|rule| existing.contains(rule)) {
                        if let Err(error) = self.change_rule(rule, "del", HostError::IpRuleDel, deadline) {
                            first_error.get_or_insert(error);
                        }
                    }
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// The recorded interface name, which is also the only `dev` argument ever accepted.
    pub fn interface(&self) -> &str {
        &self.name
    }

    /// 宿主策略是否允许将该路由前缀引流到自有链路。
    pub(crate) fn pool_grants(&self) -> BTreeSet<CidrPrefix> {
        self.config.pool_grants()
    }

    pub fn allows_route(&self, prefix: CidrPrefix) -> bool {
        self.config.allows_route(prefix)
    }

    /// Namespace, name and ifindex are still the recorded ones and the watcher saw no anomaly.
    /// Consumes queued link notifications only; it never forks a snapshot. Root uses it for idle
    /// supervision between requests.
    pub fn check(&self) -> Result<()> {
        self.consume()?;
        self.identity()?;
        // A removal that raced with the identity check must be seen before the next kernel
        // operation, so the queue is drained a second time.
        self.consume()
    }

    /// Confirms the whole requested view against the independent host policy and the current host
    /// state. Only here are the accepted sets replaced.
    #[allow(clippy::too_many_arguments)]
    pub fn validate(
        &self,
        pools: &BTreeSet<CidrPrefix>,
        addresses: &BTreeSet<IpAddr>,
        routes: &BTreeSet<CidrPrefix>,
        peering_routes: &BTreeSet<CidrPrefix>,
        peering_sources: &BTreeSet<CidrPrefix>,
        masquerade: &BTreeSet<CidrPrefix>,
        forward: bool,
        endpoints: &BTreeSet<IpAddr>,
        deadline: Instant,
    ) -> Result<()> {
        // 先核对宿主授权；越权视图不进入内核快照检查。
        let mut all_routes = routes.clone();
        all_routes.extend(peering_routes.iter().copied());
        self.config.check_limits(addresses, &all_routes, endpoints)?;
        let grants = self.pool_grants();
        let ordinary: BTreeSet<_> = all_routes.difference(pools).copied().collect();
        let blocked = super::policy::disjoint(
            ordinary
                .iter()
                .chain(masquerade)
                .copied()
                .filter(|p| !p.is_default())
                .collect(),
        );
        if !pools.is_subset(routes)
            || super::policy::disjoint(pools.clone()).len() != pools.len()
            || pools.iter().any(|p| {
                p.is_default()
                    || !p.routable()
                    || p.prefix_len() == if p.addr().is_ipv4() { 32 } else { 128 }
                    || !super::policy::covers(&grants, *p)
                    || super::policy::overlaps(&blocked, *p)
            })
        {
            return Err(Error::Invalid("HOST_POOL_ROUTE_CONFLICT"));
        }
        self.config.check_addresses(addresses, &ordinary, endpoints)?;
        self.config.check_peering(peering_sources, peering_routes)?;
        self.config.check_gateway(&ordinary, masquerade, forward, endpoints)?;
        self.check()?;
        let (snapshot, observation) = Snapshot::member(
            deadline,
            self.index,
            &self.name,
            &self.config.guest_routes,
            pools,
            addresses,
        )?;
        // 其他接口和其他表已占用的快照空间不能再分给本次下发。主表与私有表
        // 可以包含同一前缀，内核会返回两条记录；本机地址还会产生 local 路由。
        for (existing, ipv4) in [(&snapshot.v4, true), (&snapshot.v6, false)] {
            let occupied = existing
                .iter()
                .filter(|route| route.interface != Some(self.index))
                .count();
            let destinations = routes
                .iter()
                .chain(peering_routes)
                .filter(|prefix| prefix.addr().is_ipv4() == ipv4)
                .count();
            let local = addresses.iter().filter(|address| address.is_ipv4() == ipv4).count();
            if occupied + destinations + local > bee_interface::ROUTE_DUMP_CAPACITY {
                return Err(Error::Host(HostError::RouteLimit));
            }
        }
        conflicts(&observation, addresses, routes, masquerade, endpoints)?;
        conflicts_peering(
            &observation,
            addresses,
            peering_routes,
            endpoints,
            self.config.peering_table(),
        )?;
        if let Some(routing) = self.config.peering_routing {
            for family in ["-4", "-6"] {
                let snapshot = self.rule_snapshot(family, deadline)?;
                check_peering_order(routing, peering_sources, peering_routes, family, &snapshot)?;
                policy_rules_present(routing, &self.owned_policy_rules, family, &snapshot)?;
            }
        }
        let mut state = self.lock();
        if state.dead {
            return Err(Error::Host(HostError::TunLost));
        }
        state.accepted = Some(Accepted {
            pools: pools.clone(),
            addresses: addresses.clone(),
            routes: routes.clone(),
            peering_routes: peering_routes.clone(),
            masquerade: masquerade.clone(),
            forward,
            endpoints: endpoints.clone(),
        });
        Ok(())
    }

    pub fn materialized_check(
        &self,
        addresses: &BTreeSet<IpAddr>,
        routes: &BTreeSet<CidrPrefix>,
        peering_routes: &BTreeSet<CidrPrefix>,
        masquerade: &BTreeSet<CidrPrefix>,
        endpoints: &BTreeSet<IpAddr>,
    ) -> MaterializedCheck {
        MaterializedCheck {
            pools: self
                .lock()
                .accepted
                .as_ref()
                .map(|a| a.pools.clone())
                .unwrap_or_default(),
            gateway: self.config.guest_routes.clone(),
            index: self.index,
            name: self.name.clone(),
            addresses: addresses.clone(),
            routes: routes.clone(),
            peering_routes: peering_routes.clone(),
            peering_table: self.config.peering_table(),
            masquerade: masquerade.clone(),
            endpoints: endpoints.clone(),
        }
    }

    /// Runs one fixed `ip` invocation against the recorded link within the request deadline.
    /// The argv shape, the device and the accepted view are re-checked first; an install also
    /// re-reads the host state and re-checks the whole accepted view against it. Nothing is looked
    /// up through `PATH`, no shell is involved, and the re-check shares the request's deadline.
    pub fn run(&self, kind: HostError, args: &[String], deadline: Instant) -> Result<()> {
        let install = {
            let state = self.lock();
            if state.dead {
                return Err(Error::Host(HostError::TunLost));
            }
            // `check_args` is an exact whitelist of `ip` argv shapes and every shape is spelled
            // out there, so an argument can never name a program. The old `program != IP` test
            // compared `args[0]` (a *subcommand* such as "link" or "-4") with the absolute program
            // path and therefore refused every request; there is no program to distinguish here,
            // so it is gone rather than rewritten. The write always execs the pinned `ip`.
            check_args(&self.config, args, state.accepted.as_ref())?;
            // Rule writes are only issued by the helper's own bring-up and cleanup paths.
            if args.get(1).is_some_and(|kind| kind == "rule") {
                return Err(refused());
            }
            // A withdrawal only removes this instance's own object; an install must still not
            // collide with an address or prefix that appeared after `validate`.
            if installs(args) { state.accepted.clone() } else { None }
        };
        self.check()?;
        if let Some(accepted) = &install {
            let (_, observation) = Snapshot::member(
                deadline,
                self.index,
                &self.name,
                &self.config.guest_routes,
                &accepted.pools,
                &accepted.addresses,
            )?;
            conflicts(
                &observation,
                &accepted.addresses,
                &accepted.routes,
                &accepted.masquerade,
                &accepted.endpoints,
            )?;
            conflicts_peering(
                &observation,
                &accepted.addresses,
                &accepted.peering_routes,
                &accepted.endpoints,
                self.config.peering_table(),
            )?;
            // 伪装只能属于一个打开了转发的版本；两者是同一个网关状态的两面。
            // NAT 表的归属由 `sync_gateway` 自己核验，那里才是唯一会写这张表的地方；
            // 这里不能要求它「已经存在」，因为地址与路由的安装先于该调用。
            if !accepted.masquerade.is_empty() && !accepted.forward {
                return Err(Error::Host(HostError::ForwardLimit));
            }
        }
        let result = self.execute(kind, args, false, deadline).map(|_| ());
        // The link can be replaced while the child runs; a second check makes the instance fail
        // closed instead of reporting success for an operation it can no longer attribute.
        let verified = self.check();
        match (result, verified) {
            // A confirmed loss of the recorded object outranks whatever the child reported.
            (_, Err(error)) => Err(error),
            (Ok(()), Ok(())) => Ok(()),
            (Err(error), Ok(())) => Err(error),
        }
    }

    /// Converges kernel forwarding and the one NAT table to the gateway half of one version.
    ///
    /// 先取得本实例专用的 NAT 表，再启用转发；退出时按归属清理。
    pub fn sync_gateway(&self, forward: bool, masquerade: &BTreeSet<CidrPrefix>, deadline: Instant) -> Result<()> {
        if masquerade.is_empty() {
            self.remove_nat(deadline)
        } else {
            self.install_nat(masquerade, deadline)?;
            if forward {
                self.enable_forwarding()?;
            }
            Ok(())
        }
    }

    /// 只记录本实例成功从 0 改为 1 的转发开关。
    fn enable_forwarding(&self) -> Result<()> {
        for path in [FORWARD_V4, FORWARD_V6] {
            let value = std::fs::read_to_string(path)?;
            if !needs_enable(&value) {
                continue;
            }
            std::fs::write(path, b"1\n").map_err(|_| Error::Host(HostError::ForwardWrite))?;
            self.lock().forwarding_written.insert(path);
        }
        Ok(())
    }

    /// Puts back only the forwarding switches this instance turned on. A switch the administrator
    /// already had on was never recorded, so it keeps its value; this never disables forwarding
    /// this instance is not responsible for.
    fn restore_forwarding(&self) -> Result<()> {
        let mut result = Ok(());
        for path in [FORWARD_V4, FORWARD_V6] {
            if !self.lock().forwarding_written.contains(path) {
                continue;
            }
            let restored = std::fs::read_to_string(path).and_then(|value| {
                if should_restore(true, &value) {
                    std::fs::write(path, b"0\n")
                } else {
                    Ok(())
                }
            });
            match restored {
                Ok(()) => {
                    self.lock().forwarding_written.remove(path);
                }
                Err(_) => {
                    result = result.and(Err(Error::Host(HostError::ForwardRestoreFailed)));
                }
            }
        }
        result
    }

    fn install_nat(&self, masquerade: &BTreeSet<CidrPrefix>, deadline: Instant) -> Result<()> {
        // Ownership is re-read on every install: a foreign table that appeared after startup is
        // refused here instead of being overwritten.
        let ownership = self.nat_ownership(deadline)?;
        if ownership == Ownership::Foreign {
            return Err(Error::Host(HostError::NatForeign));
        }
        let ruleset = nat::ruleset(&self.name, masquerade, &self.nat_marker)?;
        // 同一 nft 事务按旧 handle 删除，再独占创建新表。
        let document = match nat::deletion(ownership)? {
            Some(delete) => delete + &ruleset,
            None => ruleset,
        };
        self.nft_call(HostError::NatWrite, &["-f", "-"], Some(&document), deadline)?;
        if ownership == Ownership::Absent {
            eprintln!(
                "HOST_NAT_OWNED: netns={}:{} table=inet/bee_nat marker={}",
                self.netns.0, self.netns.1, self.nat_marker
            );
        }
        Ok(())
    }

    fn remove_nat(&self, deadline: Instant) -> Result<()> {
        self.delete_nat(self.nat_ownership(deadline)?, deadline)
    }

    fn delete_nat(&self, ownership: Ownership, deadline: Instant) -> Result<()> {
        let Some(statement) = nat::deletion(ownership)? else {
            return Ok(());
        };
        self.nft_call(HostError::NatDelete, &["-f", "-"], Some(&statement), deadline)
            .map(|_| ())
    }

    fn nat_ownership(&self, deadline: Instant) -> Result<Ownership> {
        if netns()? != self.netns {
            return Err(Error::Host(HostError::NamespaceChanged));
        }
        let document = self.nft_call(HostError::NatList, &["-j", "-a", "list", "tables"], None, deadline)?;
        let document = nat::NftDocument::parse(&document)?;
        nat::ownership(&document, &self.nat_marker)
    }

    fn nft_call(&self, kind: HostError, args: &[&str], stdin: Option<&str>, deadline: Instant) -> Result<Vec<u8>> {
        if Instant::now() >= deadline {
            return Err(Error::Host(HostError::NatDeadline));
        }
        let mut command = Command::new(format!("/proc/self/fd/{}", self.nft.as_raw_fd()));
        command
            .args(args)
            .env_clear()
            .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
            .stderr(Stdio::null())
            .stdout(if stdin.is_none() { Stdio::piped() } else { Stdio::null() });
        let mut child = command.spawn().map_err(|_| Error::Host(HostError::NatSpawn))?;
        if let Some(document) = stdin {
            let Some(pipe) = child.stdin.take() else {
                abandon(&mut child, HostError::NatStdin);
                return Err(Error::Host(HostError::NatStdin));
            };
            if let Err(error) = write_document(pipe, document, deadline) {
                abandon(&mut child, HostError::NatStdin);
                return Err(error);
            }
        }
        let output = supervise(&mut child, stdin.is_none(), deadline)?;
        if output.0.success() {
            Ok(output.1)
        } else {
            Err(Error::Host(kind))
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        match self.state.lock() {
            Ok(state) => state,
            // A panic while holding this state leaves the watcher position unknown; refuse
            // future work instead of pretending the queue was read.
            Err(poisoned) => {
                let mut state = poisoned.into_inner();
                state.dead = true;
                state
            }
        }
    }

    /// Reads every queued link notification and refuses on the first anomaly. The kernel datagram
    /// is parsed as a whole; its real length is read before the data, so truncation cannot happen.
    fn consume(&self) -> Result<()> {
        let mut state = self.lock();
        if state.dead {
            return Err(Error::Host(HostError::TunLost));
        }
        loop {
            let size = match pending(&self.watcher) {
                // Nothing queued: every notification so far has been checked.
                Ok(None) => return Ok(()),
                Ok(Some(size)) if size > 0 && size <= WATCH_BUFFER => size,
                Ok(_) => return Err(lost(&mut state, HostError::LinkTruncated)),
                Err(_) => return Err(lost(&mut state, HostError::LinkWatch)),
            };
            let mut buffer = [0u8; WATCH_BUFFER];
            match take(&self.watcher, &mut buffer[..size]) {
                Ok(read) if read == size => {}
                _ => return Err(lost(&mut state, HostError::LinkTruncated)),
            }
            if let Err(error) = scan_links(self.index, &buffer[..size]) {
                state.dead = true;
                return Err(error);
            }
        }
    }

    /// Re-reads the namespace and both directions of the name/index mapping. Any failure is
    /// permanent: the recorded object cannot be proven to still be the same device.
    fn identity(&self) -> Result<()> {
        let mut state = self.lock();
        if state.dead {
            return Err(Error::Host(HostError::TunLost));
        }
        // watcher 固定在创建设备的网络命名空间；每次都先确认调用线程仍在其中。
        match netns() {
            Ok(current) if current == self.netns => {}
            Ok(_) => return Err(lost(&mut state, HostError::NamespaceChanged)),
            Err(_) => return Err(lost(&mut state, HostError::TunLost)),
        }
        // Reuse the namespace-pinned watcher for both directions of the mapping.
        let index = rustix::net::netdevice::name_to_index(&self.watcher, &self.name)
            .map_err(|_| lost(&mut state, HostError::TunLost))?;
        if index != self.index {
            return Err(lost(&mut state, HostError::TunIndex));
        }
        let name = rustix::net::netdevice::index_to_name_inlined(&self.watcher, index).map_err(|error| {
            lost(
                &mut state,
                if error == rustix::io::Errno::ILSEQ {
                    HostError::TunName
                } else {
                    HostError::TunLost
                },
            )
        })?;
        if name.as_str() != self.name {
            return Err(lost(&mut state, HostError::TunName));
        }
        Ok(())
    }

    fn read_json(&self, kind: HostError, args: &[String], deadline: Instant) -> Result<Value> {
        ip_json(&self.pin, kind, args, deadline)
    }

    fn execute(&self, kind: HostError, args: &[String], capture: bool, deadline: Instant) -> Result<Vec<u8>> {
        execute_ip(&self.pin, kind, args, capture, deadline)
    }
}

fn ip_json(pin: &File, kind: HostError, args: &[String], deadline: Instant) -> Result<Value> {
    let output = execute_ip(pin, kind, args, true, deadline)?;
    serde_json::from_slice(&output).map_err(|_| Error::Host(HostError::SnapshotMalformed))
}

/// 执行已验证、固定到文件描述符的 ip，并在期限内回收子进程。
fn execute_ip(pin: &File, kind: HostError, args: &[String], capture: bool, deadline: Instant) -> Result<Vec<u8>> {
    if Instant::now() >= deadline {
        return Err(Error::Host(HostError::IpDeadline));
    }
    let mut command = Command::new(format!("/proc/self/fd/{}", pin.as_raw_fd()));
    command
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(if capture { Stdio::piped() } else { Stdio::null() });
    let mut child = command.spawn().map_err(|_| Error::Host(HostError::IpSpawn))?;
    let (status, output) = supervise(&mut child, capture, deadline)?;
    if status.success() {
        Ok(output)
    } else {
        Err(Error::Host(kind))
    }
}

impl Resource {
    pub fn close(&mut self) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        if netns()? != self.netns {
            return Err(Error::Host(HostError::NamespaceChanged));
        }
        let deadline = Instant::now() + super::TIMEOUT;
        let mut result = match self.nat_ownership(deadline) {
            Ok(ownership @ (Ownership::Ours(_) | Ownership::Absent)) => {
                self.restore_forwarding().and(self.delete_nat(ownership, deadline))
            }
            Ok(Ownership::Foreign) => Ok(()),
            Err(error) => Err(error),
        };
        for family in ["-4", "-6"] {
            if self
                .owned_rules
                .iter()
                .any(|rule| family_of(rule.destination) == family)
            {
                result = result.and(self.cleanup_rules(family, deadline));
            }
        }
        if result.is_ok() && !self.owned_policy_rules.is_empty() {
            result = result.and(self.cleanup_policy_rules(deadline));
            if result.is_ok() {
                self.owned_policy_rules.clear();
            }
        }
        if result.is_ok() {
            self.closed = true;
        }
        result
    }
}

impl Drop for Resource {
    fn drop(&mut self) {
        if let Err(error) = self.close() {
            eprintln!("HOST_CLEANUP_FAILED: {error}");
        }
    }
}

/// Writes one complete ruleset to `nft -f -`, bounded by the request deadline. The pipe is
/// dropped at the end, which is what tells `nft` the document is complete.
fn write_document(mut pipe: ChildStdin, document: &str, deadline: Instant) -> Result<()> {
    use std::io::Write;
    let mut written = 0;
    while written < document.len() {
        if Instant::now() >= deadline {
            return Err(Error::Host(HostError::NatDeadline));
        }
        match pipe.write(&document.as_bytes()[written..]) {
            Ok(0) => return Err(Error::Host(HostError::NatStdin)),
            Ok(count) => written += count,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(POLL);
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn require_tool_net_admin() -> Result<()> {
    // Linux UAPI：普通可执行文件通过 ambient capability，或通过未禁用的 root exec 规则获得权限。
    const CAP_NET_ADMIN: libc::c_ulong = 12;
    let uid = rustix::process::getuid().as_raw();
    let euid = rustix::process::geteuid().as_raw();
    // SAFETY: 这些 prctl 查询只接受整数参数，不修改当前线程，也不访问指针。
    let (ambient, securebits, bounding) = unsafe {
        (
            libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_IS_SET as libc::c_ulong,
                CAP_NET_ADMIN,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            ),
            libc::prctl(libc::PR_GET_SECUREBITS, 0, 0, 0, 0),
            libc::prctl(
                libc::PR_CAPBSET_READ,
                CAP_NET_ADMIN,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            ),
        )
    };
    if child_receives_net_admin(uid == 0 && euid == 0, ambient == 1, securebits, bounding == 1) {
        return Ok(());
    }
    eprintln!(
        "HOST_CHILD_NET_ADMIN_REQUIRED: ip and nft need CAP_NET_ADMIN after exec; use a root service with CAP_NET_ADMIN or configure AmbientCapabilities=CAP_NET_ADMIN. Setting a file capability on bee alone is insufficient."
    );
    Err(Error::Host(HostError::ChildNetAdminRequired))
}

fn child_receives_net_admin(root: bool, ambient: bool, securebits: libc::c_int, bounding: bool) -> bool {
    const SECBIT_NOROOT: libc::c_int = 1;
    ambient || (root && securebits >= 0 && securebits & SECBIT_NOROOT == 0 && bounding)
}

// 发行版可能在 /usr/sbin 安装管理工具。只选择固定路径，宿主操作仍逐级核验并固定文件描述符。
fn tool_path(bin: &'static str, sbin: &'static str) -> &'static str {
    match std::fs::symlink_metadata(bin) {
        Err(error) if error.kind() == ErrorKind::NotFound => sbin,
        Ok(meta) if meta.is_symlink() => sbin,
        _ => bin,
    }
}

pub fn ip_path() -> &'static str {
    tool_path("/usr/bin/ip", "/usr/sbin/ip")
}

fn nft_path() -> &'static str {
    tool_path("/usr/bin/nft", "/usr/sbin/nft")
}

fn pin_nft() -> Result<File> {
    super::policy::executable(std::path::Path::new(nft_path()))
}

fn reserved_policy_priority(routing: PeeringRouting, priority: u32) -> bool {
    let source_end = routing
        .source_priority
        .saturating_add(MAX_PEERING_RULES as u32)
        .min(32766);
    let fallback_end = routing
        .fallback_priority
        .saturating_add(MAX_PEERING_RULES as u32)
        .min(32766);
    (routing.source_priority..source_end).contains(&priority)
        || (routing.fallback_priority..fallback_end).contains(&priority)
}

#[derive(Debug, Clone)]
struct RuleSnapshot {
    entries: Vec<RuleEntry>,
}

#[derive(Debug, Clone, Default)]
struct RuleKeys {
    priority: bool,
    src: bool,
    srclen: bool,
    dst: bool,
    dstlen: bool,
    table: bool,
    protocol: bool,
    suppress_prefixlen: bool,
    action: bool,
    fwmark: bool,
    fwmask: bool,
    unknown: bool,
}

impl RuleKeys {
    fn peering_allows(&self, suppress_configured: bool) -> bool {
        !self.unknown
            && !self.action
            && !self.fwmark
            && !self.fwmask
            && (!self.suppress_prefixlen || suppress_configured)
    }

    fn coexist_allows(&self) -> bool {
        !self.unknown && !self.srclen && !self.table && !self.suppress_prefixlen
    }
}

#[derive(Debug, Clone, Copy)]
enum RulePrefixField {
    Missing,
    All,
    Valid { address: IpAddr, inline_len: Option<u8> },
    Invalid,
}

#[derive(Debug, Clone, Copy)]
enum RuleLengthField {
    Missing,
    Invalid,
    Value(u8),
}

#[derive(Debug, Clone, Copy)]
enum RuleTableField {
    Missing,
    Invalid,
    Value(u32),
}

impl RuleTableField {
    fn get(self) -> Result<Option<u32>> {
        match self {
            Self::Missing => Ok(Some(254)),
            Self::Invalid => Err(Error::Host(HostError::SnapshotMalformed)),
            Self::Value(table) => Ok(Some(table)),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum MarkField {
    Missing,
    Invalid,
    Value(u32),
}

#[derive(Debug, Clone)]
struct RuleEntry {
    keys: RuleKeys,
    priority: Option<u32>,
    source: RulePrefixField,
    source_len: RuleLengthField,
    destination: RulePrefixField,
    destination_len: RuleLengthField,
    table: RuleTableField,
    protocol: Option<u32>,
    suppress_prefixlen: Option<u8>,
    action_prohibit: bool,
    fwmark: Option<u32>,
    fwmask: MarkField,
}

fn mark_value(value: &Value) -> Option<u32> {
    value
        .as_str()
        .and_then(parse_mark)
        .or_else(|| value.as_u64().and_then(|number| u32::try_from(number).ok()))
}

fn prefix_field(value: Option<&Value>) -> RulePrefixField {
    let Some(value) = value else {
        return RulePrefixField::Missing;
    };
    let Some(text) = value.as_str() else {
        return RulePrefixField::Invalid;
    };
    if text == "all" {
        return RulePrefixField::All;
    }
    let (address_text, inline_len) = match text.split_once('/') {
        Some((address, len)) => {
            let Ok(len) = len.parse::<u8>() else {
                return RulePrefixField::Invalid;
            };
            (address, Some(len))
        }
        None => (text, None),
    };
    match address_text.parse::<IpAddr>() {
        Ok(address) => RulePrefixField::Valid { address, inline_len },
        Err(_) => RulePrefixField::Invalid,
    }
}

fn length_field(value: Option<&Value>) -> RuleLengthField {
    let Some(value) = value else {
        return RuleLengthField::Missing;
    };
    match value.as_u64().and_then(|value| u8::try_from(value).ok()) {
        Some(length) => RuleLengthField::Value(length),
        None => RuleLengthField::Invalid,
    }
}

impl RuleSnapshot {
    fn parse(value: &Value) -> Result<Self> {
        let malformed = || Error::Host(HostError::SnapshotMalformed);
        let entries = value.as_array().ok_or_else(malformed)?;
        let mut parsed = Vec::with_capacity(entries.len());
        for entry in entries {
            let entry = entry.as_object().ok_or_else(malformed)?;
            let mut keys = RuleKeys::default();
            for key in entry.keys() {
                match key.as_str() {
                    "priority" => keys.priority = true,
                    "src" => keys.src = true,
                    "srclen" => keys.srclen = true,
                    "dst" => keys.dst = true,
                    "dstlen" => keys.dstlen = true,
                    "table" => keys.table = true,
                    "protocol" => keys.protocol = true,
                    "suppress_prefixlen" => keys.suppress_prefixlen = true,
                    "action" => keys.action = true,
                    "fwmark" => keys.fwmark = true,
                    "fwmask" => keys.fwmask = true,
                    _ => keys.unknown = true,
                }
            }
            let priority = entry
                .get("priority")
                .and_then(Value::as_u64)
                .and_then(|value| u32::try_from(value).ok());
            let table = match entry.get("table") {
                None => RuleTableField::Missing,
                Some(Value::Number(number)) => number
                    .as_u64()
                    .and_then(|value| u32::try_from(value).ok())
                    .map_or(RuleTableField::Invalid, RuleTableField::Value),
                Some(Value::String(text)) => match text.as_str() {
                    "main" => RuleTableField::Value(254),
                    "default" => RuleTableField::Value(253),
                    "local" => RuleTableField::Value(255),
                    _ => text
                        .parse::<u32>()
                        .map_or(RuleTableField::Invalid, RuleTableField::Value),
                },
                Some(_) => RuleTableField::Invalid,
            };
            let protocol = match entry.get("protocol") {
                Some(Value::String(text)) => text.parse().ok(),
                Some(Value::Number(number)) => number.as_u64().and_then(|value| u32::try_from(value).ok()),
                _ => None,
            };
            let fwmask = match entry.get("fwmask") {
                None => MarkField::Missing,
                Some(value) => match mark_value(value) {
                    Some(mark) => MarkField::Value(mark),
                    None => MarkField::Invalid,
                },
            };
            parsed.push(RuleEntry {
                keys,
                priority,
                source: prefix_field(entry.get("src")),
                source_len: length_field(entry.get("srclen")),
                destination: prefix_field(entry.get("dst")),
                destination_len: length_field(entry.get("dstlen")),
                table,
                protocol,
                suppress_prefixlen: entry
                    .get("suppress_prefixlen")
                    .and_then(Value::as_u64)
                    .and_then(|value| u8::try_from(value).ok()),
                action_prohibit: entry.get("action").and_then(Value::as_str) == Some("prohibit"),
                fwmark: entry.get("fwmark").and_then(mark_value),
                fwmask,
            });
        }
        Ok(Self { entries: parsed })
    }
}

fn rule_prefix(field: RulePrefixField, length_field: RuleLengthField, ipv6: bool) -> Result<Option<CidrPrefix>> {
    let malformed = || Error::Host(HostError::SnapshotMalformed);
    let (address, inline_len) = match field {
        RulePrefixField::Missing | RulePrefixField::All => return Ok(None),
        RulePrefixField::Invalid => return Err(malformed()),
        RulePrefixField::Valid { address, inline_len } => (address, inline_len),
    };
    if address.is_ipv6() != ipv6 {
        return Err(malformed());
    }
    let length = match length_field {
        RuleLengthField::Missing => inline_len.unwrap_or(if ipv6 { 128 } else { 32 }),
        RuleLengthField::Invalid => return Err(malformed()),
        RuleLengthField::Value(length) => length,
    };
    CidrPrefix::new(address, length)
        .map(Some)
        .map_err(|_| Error::Host(HostError::SnapshotMalformed))
}

fn peering_rule_matches(rule: &PeeringRule, entry: &RuleEntry, ipv6: bool) -> Result<bool> {
    let malformed = || Error::Host(HostError::SnapshotMalformed);
    if !entry.keys.peering_allows(rule.suppress_prefixlen.is_some()) {
        return Ok(false);
    }
    let priority = entry.priority.ok_or_else(malformed)?;
    if priority != rule.priority
        || entry.table.get()? != Some(rule.table)
        || entry.protocol != Some(u32::from(PEERING_RULE_PROTOCOL))
        || entry.suppress_prefixlen != rule.suppress_prefixlen
        || entry.keys.action
    {
        return Ok(false);
    }
    let source = rule_prefix(entry.source, entry.source_len, ipv6)?;
    let destination = rule_prefix(entry.destination, entry.destination_len, ipv6)?;
    Ok(match rule.selector {
        PeeringSelector::Source(prefix) => source == Some(prefix) && destination.is_none(),
        PeeringSelector::Destination(prefix) => source.is_none() && destination == Some(prefix),
    })
}

/// 只比较同族、导入前缀重叠的私有表。另一表的主表优先规则位于其私有回退前一位。
fn check_peering_order(
    routing: PeeringRouting,
    sources: &BTreeSet<CidrPrefix>,
    imports: &BTreeSet<CidrPrefix>,
    family: &str,
    snapshot: &RuleSnapshot,
) -> Result<()> {
    if imports.is_empty() {
        return Ok(());
    }
    let ipv6 = family == "-6";
    let mut foreign_sources = BTreeMap::new();
    let mut foreign_routes = Vec::new();
    for entry in &snapshot.entries {
        if entry.protocol != Some(u32::from(PEERING_RULE_PROTOCOL))
            || !entry.keys.peering_allows(false)
            || entry.keys.action
        {
            continue;
        }
        let Some(table @ 1..=252) = entry.table.get()? else {
            continue;
        };
        if table == routing.table {
            continue;
        }
        let priority = entry.priority.ok_or(Error::Host(HostError::SnapshotMalformed))?;
        match (
            rule_prefix(entry.source, entry.source_len, ipv6)?,
            rule_prefix(entry.destination, entry.destination_len, ipv6)?,
        ) {
            (Some(_), None) => {
                let last = foreign_sources.entry(table).or_insert(priority);
                *last = (*last).max(priority);
            }
            (None, Some(prefix)) => foreign_routes.push((table, priority, prefix)),
            _ => {}
        }
    }
    let last_source = sources
        .iter()
        .enumerate()
        .rev()
        .find(|(_, p)| p.addr().is_ipv6() == ipv6)
        .map(|(i, _)| routing.source_priority + i as u32);
    for (table, priority, prefix) in foreign_routes {
        for (i, import) in imports.iter().enumerate() {
            if import.overlaps(&prefix)
                && (last_source.is_some_and(|p| p >= priority.saturating_sub(1))
                    || foreign_sources
                        .get(&table)
                        .is_some_and(|p| *p >= routing.fallback_priority + 2 * i as u32))
            {
                return Err(Error::Host(HostError::PolicyRuleConflict));
            }
        }
    }
    Ok(())
}

/// 核对外部规则没有占用本实例的表和保留优先级，并返回当前快照中存在的已归属规则。
fn policy_rules_present(
    routing: PeeringRouting,
    owned: &BTreeSet<PeeringRule>,
    family: &str,
    snapshot: &RuleSnapshot,
) -> Result<BTreeSet<PeeringRule>> {
    let malformed = || Error::Host(HostError::SnapshotMalformed);
    let ipv6 = family == "-6";
    let mut found = BTreeSet::new();
    for entry in &snapshot.entries {
        let priority = entry.priority.ok_or_else(malformed)?;
        let mut matched = false;
        for rule in owned.iter().filter(|rule| rule.family() == family) {
            if peering_rule_matches(rule, entry, ipv6)? {
                found.insert(*rule);
                matched = true;
                break;
            }
        }
        if matched {
            continue;
        }
        if entry.table.get()? == Some(routing.table) {
            return Err(Error::Host(HostError::PolicyTableConflict));
        }
        if reserved_policy_priority(routing, priority) {
            return Err(Error::Host(HostError::PolicyRuleConflict));
        }
    }
    Ok(found)
}

fn present_policy_rules(rules: &[PeeringRule], family: &str, snapshot: &RuleSnapshot) -> Result<BTreeSet<PeeringRule>> {
    let ipv6 = family == "-6";
    let mut found = BTreeSet::new();
    for entry in &snapshot.entries {
        for rule in rules {
            if peering_rule_matches(rule, entry, ipv6)? {
                found.insert(*rule);
            }
        }
    }
    Ok(found)
}

fn check_peering_rule_args(config: &Config, args: &[String]) -> Result<()> {
    let text = args.iter().map(String::as_str).collect::<Vec<_>>();
    let routing = config
        .peering_routing
        .ok_or(Error::Host(HostError::PolicyRoutingUnconfigured))?;
    let fallback_start = routing.fallback_priority;
    let fallback_end = fallback_start.saturating_add(MAX_PEERING_RULES as u32).min(32766);
    let valid = |family: &str, priority: u32, prefix: CidrPrefix, table: u32, parent: bool, protocol: &str| {
        !prefix.is_default()
            && (family == "-4") == prefix.addr().is_ipv4()
            && protocol.parse::<u16>().ok() == Some(PEERING_RULE_PROTOCOL)
            && match (parent, table) {
                (false, _) if table == routing.table => {
                    (routing.source_priority
                        ..routing
                            .source_priority
                            .saturating_add(MAX_PEERING_RULES as u32)
                            .min(32766))
                        .contains(&priority)
                        || (fallback_start..fallback_end).contains(&priority)
                }
                (true, 254) => (fallback_start..fallback_end).contains(&priority),
                _ => false,
            }
    };
    match text.as_slice() {
        [
            family @ ("-4" | "-6"),
            "rule",
            "add" | "del",
            "pref",
            priority,
            selector @ ("from" | "to"),
            prefix,
            "lookup",
            table,
            "protocol",
            protocol,
        ] => {
            let prefix = route_prefix(family, prefix)?;
            let priority: u32 = priority.parse().map_err(|_| refused())?;
            let table: u32 = table.parse().map_err(|_| refused())?;
            let selected_source = *selector == "from";
            if selected_source && !(routing.source_priority..fallback_start).contains(&priority) {
                return Err(refused());
            }
            if !selected_source && !(fallback_start..fallback_end).contains(&priority) {
                return Err(refused());
            }
            if valid(family, priority, prefix, table, false, protocol) {
                Ok(())
            } else {
                Err(refused())
            }
        }
        [
            family @ ("-4" | "-6"),
            "rule",
            "add" | "del",
            "pref",
            priority,
            "to",
            prefix,
            "lookup",
            "main",
            "suppress_prefixlength",
            "0",
            "protocol",
            protocol,
        ] => {
            let prefix = route_prefix(family, prefix)?;
            let priority: u32 = priority.parse().map_err(|_| refused())?;
            if valid(family, priority, prefix, 254, true, protocol) {
                Ok(())
            } else {
                Err(refused())
            }
        }
        _ => Err(refused()),
    }
}

/// Reads only the priorities the administrator reserved for this family. Other rules need not
/// have the same shape; at our priorities unfamiliar selectors are collisions, not matches.
/// Reads only the priorities the administrator reserved for this family. Other rules need not
/// have the same shape; at our priorities unfamiliar selectors are collisions, not matches.
fn existing_rules(desired: &[Rule], snapshot: &RuleSnapshot) -> Result<Vec<Rule>> {
    let malformed = || Error::Host(HostError::SnapshotMalformed);
    let mut found = Vec::new();
    for entry in &snapshot.entries {
        let priority = entry.priority.ok_or_else(malformed)?;
        let mut same_priority = desired.iter().filter(|rule| rule.selector.priority == priority);
        let Some(first) = same_priority.next() else {
            continue;
        };
        let rule = std::iter::once(first)
            .chain(same_priority)
            .find(|rule| rule_matches(**rule, entry));
        match rule {
            Some(rule) if !found.contains(rule) => found.push(*rule),
            _ => return Err(Error::Host(HostError::CoexistRuleConflict)),
        }
    }
    Ok(found)
}

fn rule_matches(rule: Rule, entry: &RuleEntry) -> bool {
    if !entry.keys.coexist_allows() || !matches!(entry.source, RulePrefixField::All) || !entry.action_prohibit {
        return false;
    }
    // iproute2 omits the mask when all bits are selected.
    let mask = match entry.fwmask {
        MarkField::Missing => Some(u32::MAX),
        MarkField::Invalid => None,
        MarkField::Value(mask) => Some(mask),
    };
    entry.fwmark == Some(rule.selector.fwmark)
        && mask == Some(rule.selector.mask)
        && rule_destination(entry) == Some((rule.destination.address, rule.destination.length))
}

fn rule_destination(entry: &RuleEntry) -> Option<(IpAddr, u8)> {
    let RulePrefixField::Valid { address, inline_len } = entry.destination else {
        return None;
    };
    // Older iproute2 appends the length to `dst` instead of printing a separate `dstlen`.
    if let Some(length) = inline_len {
        return if entry.keys.dstlen {
            None
        } else {
            Some((address, length))
        };
    }
    let length = match entry.destination_len {
        RuleLengthField::Value(length) => length,
        RuleLengthField::Missing if address.is_ipv4() => 32,
        RuleLengthField::Missing => 128,
        RuleLengthField::Invalid => return None,
    };
    Some((address, length))
}

/// Reports the queued datagram's real size without consuming it. `Ok(None)` means the queue is
/// empty.
fn pending(fd: &OwnedFd) -> std::io::Result<Option<usize>> {
    loop {
        match rustix::net::recv(
            fd,
            &mut [0u8; 0][..],
            rustix::net::RecvFlags::PEEK | rustix::net::RecvFlags::TRUNC,
        ) {
            Ok((_, size)) => return Ok(Some(size)),
            Err(rustix::io::Errno::INTR) => continue,
            Err(rustix::io::Errno::AGAIN) => return Ok(None),
            Err(error) => return Err(error.into()),
        }
    }
}

/// Consumes one datagram into a buffer sized exactly to its reported length.
fn take(fd: &OwnedFd, buffer: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match rustix::net::recv(fd, &mut *buffer, rustix::net::RecvFlags::empty()) {
            Ok((size, _)) => return Ok(size),
            Err(rustix::io::Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

/// Marks the resource permanently unusable and returns the stable reason.
fn lost(state: &mut State, code: HostError) -> Error {
    state.dead = true;
    Error::Host(code)
}

/// Opens a netlink socket subscribed to link notifications. Non-blocking, close-on-exec, and bound
/// before the device exists so no removal can be missed.
fn watch() -> Result<OwnedFd> {
    let fd = rustix::net::socket_with(
        rustix::net::AddressFamily::NETLINK,
        rustix::net::SocketType::RAW,
        rustix::net::SocketFlags::NONBLOCK | rustix::net::SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|_| Error::Host(HostError::LinkWatch))?;
    // SAFETY: sockaddr_nl is C plain old data where all zero is a valid value.
    let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // Port id 0 lets the kernel assign a unique local port id.
    address.nl_pid = 0;
    address.nl_groups = RTMGRP_LINK;
    // rustix does not expose a netlink sockaddr for bind; retain the Linux ABI call here.
    // SAFETY: bind reads exactly the live sockaddr_nl whose length is passed.
    let bound = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &address as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if bound != 0 {
        return Err(Error::Host(HostError::LinkWatch));
    }
    Ok(fd)
}

/// Parses one netlink datagram. A removal of the recorded index, an overflow, a malformed frame or
/// any unexpected message type is refused; notifications about other links are ignored.
fn scan_links(index: u32, data: &[u8]) -> Result<()> {
    let mut rest = data;
    while !rest.is_empty() {
        if rest.len() < NLMSG_HEADER {
            return Err(Error::Host(HostError::LinkTruncated));
        }
        let length = native_u32(&rest[0..4]) as usize;
        let kind = native_u16(&rest[4..6]);
        if length < NLMSG_HEADER {
            return Err(Error::Host(HostError::LinkMalformed));
        }
        if length > rest.len() {
            return Err(Error::Host(HostError::LinkTruncated));
        }
        // Every message is padded to a four-byte boundary, padding included in the datagram.
        let aligned = (length + 3) & !3;
        if aligned > rest.len() {
            return Err(Error::Host(HostError::LinkTruncated));
        }
        match kind {
            NLMSG_NOOP | NLMSG_DONE => {}
            NLMSG_ERROR => return Err(Error::Host(HostError::LinkError)),
            NLMSG_OVERRUN => return Err(Error::Host(HostError::LinkOverrun)),
            RTM_NEWLINK => {
                link_index(&rest[..length])?;
            }
            RTM_DELLINK => {
                if link_index(&rest[..length])? == index {
                    return Err(Error::Host(HostError::LinkRemoved));
                }
            }
            _ => return Err(Error::Host(HostError::LinkMalformed)),
        }
        rest = &rest[aligned..];
    }
    Ok(())
}

fn link_index(message: &[u8]) -> Result<u32> {
    if message.len() < NLMSG_HEADER + IFINFOMSG {
        return Err(Error::Host(HostError::LinkTruncated));
    }
    let raw = native_u32(&message[NLMSG_HEADER + 4..NLMSG_HEADER + 8]) as i32;
    u32::try_from(raw).map_err(|_| Error::Host(HostError::LinkMalformed))
}

/// Netlink writes host integers; the slices above are exactly two or four bytes long.
fn native_u16(bytes: &[u8]) -> u16 {
    u16::from_ne_bytes([bytes[0], bytes[1]])
}

fn native_u32(bytes: &[u8]) -> u32 {
    u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// The read-side header length that goes with the creation flag. One function, so the value
/// declared to the child and the device the kernel created can never disagree.
/// Whether a forwarding switch read as `value` still has to be written to 1.
///
/// 读到 1 时保留管理员或其他服务已启用的转发。
fn needs_enable(value: &str) -> bool {
    value.trim() != "1"
}

/// Whether a switch this instance wrote must be put back to 0: only if it recorded the write and
/// the switch is still 1. A value that changed underneath is an external decision.
fn should_restore(written: bool, value: &str) -> bool {
    written && value.trim() == "1"
}

fn netns() -> Result<(u64, u64)> {
    let metadata =
        std::fs::metadata("/proc/thread-self/ns/net").map_err(|_| Error::Host(HostError::NamespaceUnavailable))?;
    Ok((metadata.dev(), metadata.ino()))
}

fn index_of(name: &str) -> Result<u32> {
    if name.is_empty() || name.len() >= IF_NAME_MAX || name.as_bytes().contains(&0) {
        return Err(Error::Host(HostError::TunName));
    }
    let socket = std::os::unix::net::UnixDatagram::unbound().map_err(|_| Error::Host(HostError::TunIndex))?;
    rustix::net::netdevice::name_to_index(&socket, name).map_err(|_| Error::Host(HostError::TunIndex))
}

fn name_of(index: u32) -> Result<String> {
    let socket = std::os::unix::net::UnixDatagram::unbound().map_err(|_| Error::Host(HostError::TunIndex))?;
    rustix::net::netdevice::index_to_name(&socket, index).map_err(|error| {
        Error::Host(if error == rustix::io::Errno::ILSEQ {
            HostError::TunName
        } else {
            HostError::TunIndex
        })
    })
}

fn pin_ip() -> Result<File> {
    // Linux opens the pinned ELF before applying CLOEXEC; the helper need not inherit its FD.
    super::policy::executable(std::path::Path::new(ip_path()))
}

/// Accepts only the fixed argv list. Link writes require the recorded device and any added
/// address or route must be in the last validated view. Rule writes require an exact policy rule.
fn check_args(config: &Config, args: &[String], accepted: Option<&Accepted>) -> Result<()> {
    let name = config.tun_name.as_str();
    let text = args.iter().map(String::as_str).collect::<Vec<_>>();
    // Matching a `&[&str]` slice binds `&&str` for each element; deref coercion covers the rest.
    match text.as_slice() {
        ["-j", "-4" | "-6", "rule", "show"] => Ok(()),
        [
            family @ ("-4" | "-6"),
            "rule",
            "add" | "del",
            "pref",
            priority,
            "fwmark",
            mark,
            "to",
            destination,
            "prohibit",
        ] => {
            // Compare canonical argv, not a second parser with possibly different numeric bases
            // from iproute2. In particular, no extra selectors or shorter destination prefixes.
            if rules(config, family).any(|rule| {
                rule.selector.priority.to_string() == *priority
                    && rule.destination.to_string() == *destination
                    && rule.mark() == *mark
            }) {
                Ok(())
            } else {
                Err(refused())
            }
        }
        ["link", "set", "dev", device, "up"] => {
            if *device == name {
                Ok(())
            } else {
                Err(refused())
            }
        }
        ["-6", "address", "add", prefix, "dev", device, "nodad"] => {
            if *device != name {
                return Err(refused());
            }
            address_add(host_prefix("-6", prefix)?, accepted)
        }
        [family, "address", operation, prefix, "dev", device] => {
            let target = host_prefix(family, prefix)?;
            if *device != name {
                return Err(refused());
            }
            match (*family, *operation) {
                ("-4", "add") => address_add(target, accepted),
                // An IPv6 install is only ever issued with `nodad`, which the arm above covers.
                ("-6", "add") => Err(refused()),
                (_, "del") => Ok(()),
                _ => Err(refused()),
            }
        }
        // A route is a whole prefix, from `/0` through a host route. No `via`, `metric`, `table`,
        // `proto`, `src` or any other argument is ever accepted: the shape is exactly this.
        [family, "route", operation, prefix, "dev", device] => {
            let target = route_prefix(family, prefix)?;
            if *device != name {
                return Err(refused());
            }
            match *operation {
                "add" => route_add(target, accepted),
                // A withdrawal only removes an object of this device; it needs no view.
                "del" => Ok(()),
                _ => Err(refused()),
            }
        }
        [
            family,
            "route",
            operation,
            prefix,
            "dev",
            device,
            "table",
            table,
            "protocol",
            protocol,
        ] => {
            let target = route_prefix(family, prefix)?;
            if *device != name || *protocol != PEERING_RULE_PROTOCOL.to_string() {
                return Err(refused());
            }
            let table: u32 = table.parse().map_err(|_| refused())?;
            if config.peering_table() != Some(table) {
                return Err(refused());
            }
            match *operation {
                "add" => peering_route_add(target, accepted),
                "del" => Ok(()),
                _ => Err(refused()),
            }
        }
        // Read-only observation, used by the helper's own checks and by tests. No operands.
        ["-4" | "-6", "route", "show"] => Ok(()),
        _ => Err(refused()),
    }
}

fn refused() -> Error {
    Error::Host(HostError::CommandRefused)
}

/// Whether this argv installs an address or a route, which requires the extra conflict re-check
/// against the current host state. `link set ... up` and every deletion do not.
fn installs(args: &[String]) -> bool {
    let text = args.iter().map(String::as_str).collect::<Vec<_>>();
    matches!(
        text.as_slice(),
        [_, "address", "add", ..]
            | [_, "route", "add", _, "dev", _]
            | [_, "route", "add", _, "dev", _, "table", _, "protocol", _]
    )
}

/// One route prefix whose family flag agrees with its address, in canonical form. `ip` accepts
/// the bare `default` spelling for `/0`; that alias is refused here so a caller can never express
/// a prefix the validated view did not contain verbatim.
fn route_prefix(family: &str, text: &str) -> Result<CidrPrefix> {
    let (address, bits) = text.split_once('/').ok_or_else(refused)?;
    let address = address.parse::<IpAddr>().map_err(|_| refused())?;
    if (family == "-4") != address.is_ipv4() {
        return Err(refused());
    }
    let prefix = CidrPrefix::new(address, bits.parse::<u8>().map_err(|_| refused())?)?;
    // Only the canonical spelling is accepted, so the view lookup cannot succeed for a second
    // textual form of the same prefix.
    if prefix.to_string() != text {
        return Err(refused());
    }
    Ok(prefix)
}

/// A single-host prefix whose family flag agrees with the address. Anything else, including
/// `default`, a subnet prefix and a missing prefix length, is refused.
fn host_prefix(family: &str, text: &str) -> Result<IpAddr> {
    let (address, bits) = text.split_once('/').ok_or_else(refused)?;
    let address = address.parse::<IpAddr>().map_err(|_| refused())?;
    let host = match (family, &address) {
        ("-4", IpAddr::V4(_)) => 32,
        ("-6", IpAddr::V6(_)) => 128,
        _ => return Err(refused()),
    };
    if bits.parse::<u8>().map_err(|_| refused())? != host {
        return Err(refused());
    }
    Ok(address)
}

fn address_add(address: IpAddr, accepted: Option<&Accepted>) -> Result<()> {
    let accepted = accepted.ok_or(Error::Host(HostError::ViewNotValidated))?;
    if !accepted.addresses.contains(&address) {
        return Err(Error::Host(HostError::AddressUnplanned));
    }
    if accepted.endpoints.contains(&address) {
        return Err(Error::Host(HostError::EndpointConflict));
    }
    Ok(())
}

/// A route install or withdrawal must name a prefix from the last validated view, and no
/// endpoint may be captured by it.
fn route_add(prefix: CidrPrefix, accepted: Option<&Accepted>) -> Result<()> {
    let accepted = accepted.ok_or(Error::Host(HostError::ViewNotValidated))?;
    if !accepted.routes.contains(&prefix) {
        return Err(Error::Host(HostError::RouteUnplanned));
    }
    if super::guard::contains_endpoint(prefix, &accepted.endpoints) {
        return Err(Error::Host(HostError::EndpointConflict));
    }
    Ok(())
}

fn peering_route_add(prefix: CidrPrefix, accepted: Option<&Accepted>) -> Result<()> {
    let accepted = accepted.ok_or(Error::Host(HostError::ViewNotValidated))?;
    if !accepted.peering_routes.contains(&prefix) {
        return Err(Error::Host(HostError::RouteUnplanned));
    }
    if super::guard::contains_endpoint(prefix, &accepted.endpoints) {
        return Err(Error::Host(HostError::EndpointConflict));
    }
    Ok(())
}

/// Local addresses of every interface except the recorded one, which owns its own objects.
/// Local addresses of every interface except the recorded one, which owns its own objects.
fn addresses_of(ours: u32, links: &[LinkSnapshot]) -> Result<BTreeSet<IpAddr>> {
    let mut foreign = BTreeSet::new();
    for link in links {
        if link.index == ours {
            continue;
        }
        for address in &link.addresses {
            foreign.insert(address.ip);
        }
    }
    Ok(foreign)
}

/// Every non-default prefix in the snapshot that captures traffic and does not belong to the
/// recorded device. The snapshot covers every table, so policy-table routes of other interfaces
/// are included, except Bee private peering routes marked with the dedicated route protocol when
/// checking a member instance's main-table conflicts. The `local` table holds addresses rather
/// than forwarding prefixes. A `throw` rule is dropped after its shape was validated, because it
/// cannot capture the prefix. Malformed entries fail closed.
fn routes_of(ours: Option<u32>, routes: &[RouteInfo], ipv6: bool) -> Result<Vec<(IpAddr, u8)>> {
    let mut prefixes = Vec::new();
    for route in routes {
        let kind = route_kind(route)?;
        // 普通成员单独核对本机地址；Guest 前置检查也把 local 表中手动配置的目的前缀计入冲突。
        if route.table == 255 && ours.is_some() {
            continue;
        }
        // 本机其他 Bee 实例的私有 peering 表路由带专用协议标记；它们按策略规则与主表协作，
        // 不构成主表路由的主机覆盖冲突。Guest 检查仍把这类路由视为普通覆盖。
        if ours.is_some() && u16::from(route.protocol) == PEERING_RULE_PROTOCOL {
            continue;
        }
        if kind.address_derived() && ours.is_some() {
            // 普通成员的本地地址通过地址快照检查。
            continue;
        }
        if !kind.address_derived() && !kind.forwarding() {
            return Err(Error::Host(HostError::SnapshotMalformed));
        }
        let prefix = route_destination(route, ipv6)?;
        // The default route is never itself an overlap; a prefix of length zero is the same route
        // written differently.
        if prefix.prefix_len() == 0 {
            continue;
        }
        if ours.is_some() && route.interface == ours {
            continue;
        }
        // A `throw` rule does not capture the prefix: it only records that this table has no
        // matching route, and policy-rule iteration continues, so an identical host route in
        // another table stays usable. Every other forwarding type, including the ones that drop
        // traffic, keeps its coverage.
        if kind == RouteKind::Throw {
            continue;
        }
        prefixes.push((prefix.addr(), prefix.prefix_len()));
    }
    Ok(prefixes)
}

fn covers(prefix: (IpAddr, u8), address: IpAddr) -> bool {
    let (network, bits) = prefix;
    match (network, address) {
        (IpAddr::V4(network), IpAddr::V4(address)) if bits <= 32 => {
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(bits))
            };
            u32::from(network) & mask == u32::from(address) & mask
        }
        (IpAddr::V6(network), IpAddr::V6(address)) if bits <= 128 => {
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(bits))
            };
            u128::from(network) & mask == u128::from(address) & mask
        }
        _ => false,
    }
}

pub fn check_endpoints(
    addresses: &BTreeSet<IpAddr>,
    routes: &BTreeSet<CidrPrefix>,
    masquerade: &BTreeSet<CidrPrefix>,
    endpoints: &BTreeSet<IpAddr>,
) -> Result<()> {
    if addresses.iter().any(|address| endpoints.contains(address))
        || routes
            .iter()
            .chain(masquerade.iter().filter(|prefix| !prefix.is_default()))
            .any(|prefix| super::guard::contains_endpoint(*prefix, endpoints))
    {
        return Err(Error::Host(HostError::EndpointConflict));
    }
    Ok(())
}

/// A requested address or route may not be an address of another interface, may not fall inside
/// any other interface's capturing non-default prefix (LAN, VPN, another TUN, any routing table)
/// and may not be an endpoint. A `throw` rule is not such a prefix.
/// 私有 peering 表的冲突规则：允许与外部地址和主表路由重叠，但仍不得覆盖本实例地址、
/// 端点，也不得与外部接口共用一个表。
fn conflicts_peering(
    observation: &Observation,
    addresses: &BTreeSet<IpAddr>,
    peering_routes: &BTreeSet<CidrPrefix>,
    endpoints: &BTreeSet<IpAddr>,
    table: Option<u32>,
) -> Result<()> {
    if peering_routes.is_empty() && table.is_none() {
        return Ok(());
    }
    let table = table.ok_or(Error::Host(HostError::PolicyRoutingUnconfigured))?;
    if observation.tables.contains(&table) {
        return Err(Error::Host(HostError::PolicyTableConflict));
    }
    check_endpoints(&BTreeSet::new(), peering_routes, &BTreeSet::new(), endpoints)?;
    for route in peering_routes {
        if addresses.iter().any(|address| route.contains(*address)) {
            return Err(Error::Host(HostError::LocalConflict));
        }
    }
    Ok(())
}

fn conflicts(
    observation: &Observation,
    addresses: &BTreeSet<IpAddr>,
    routes: &BTreeSet<CidrPrefix>,
    masquerade: &BTreeSet<CidrPrefix>,
    endpoints: &BTreeSet<IpAddr>,
) -> Result<()> {
    // A default route covers every endpoint by construction, so it is exempt from the endpoint
    // check just as it is exempt from the grant check: it is the exit role, not a network this
    // host is addressed in. Everything it carries is already bounded by `exit_blocked`.
    check_endpoints(addresses, routes, masquerade, endpoints)?;
    // `masquerade` gets the endpoint check only, never the local-address or foreign-route ones.
    // A gateway is *addressed inside the LAN it masquerades*: its own `10.20.0.1` and that LAN's
    // connected `10.20.0.0/24` route both have to overlap the published prefix, by definition.
    // Applying those two checks here would reject every working gateway. 网关必须站在自己所
    // 发布的网段里才能转发它,所以这里只查端点。
    for address in addresses {
        if observation.local.contains(address) {
            return Err(Error::Host(HostError::LocalConflict));
        }
        if observation.routes.iter().any(|&prefix| covers(prefix, *address)) {
            return Err(Error::Host(HostError::RouteConflict));
        }
    }
    // 一条前缀不能吞掉别的接口的本地地址或路由，否则它会把本机真实流量拉进 TUN。
    for route in routes {
        for local in &observation.local {
            if route.contains(*local) {
                return Err(Error::Host(HostError::LocalConflict));
            }
        }
        if observation.routes.iter().any(|&prefix| overlaps(prefix, *route)) {
            return Err(Error::Host(HostError::RouteConflict));
        }
    }
    Ok(())
}

/// Whether a `(address, length)` snapshot prefix and a validated prefix share any address.
fn overlaps(prefix: (IpAddr, u8), other: CidrPrefix) -> bool {
    let (network, bits) = prefix;
    let same_family = network.is_ipv4() == other.addr().is_ipv4();
    if !same_family {
        return false;
    }
    let snapshot = CidrPrefix::new(network, bits.min(if network.is_ipv4() { 32 } else { 128 }))
        .expect("snapshot lengths are bounded by the family");
    snapshot.overlaps(&other)
}

/// 逐条应用路由时，子进程退出或输出可读就继续，所有命令共用原有期限。
fn supervise(child: &mut Child, capture: bool, deadline: Instant) -> Result<(ExitStatus, Vec<u8>)> {
    let mut pipe = if capture {
        let Some(pipe) = child.stdout.take() else {
            return Err(abandon(child, HostError::IpSpawn));
        };
        if set_nonblocking(&pipe).is_err() {
            return Err(abandon(child, HostError::IpOutput));
        }
        Some(pipe)
    } else {
        None
    };
    let pidfd = rustix::process::pidfd_open(
        rustix::process::Pid::from_child(child),
        rustix::process::PidfdFlags::empty(),
    )
    .ok();
    let mut output = Vec::new();
    loop {
        let status = match child.try_wait() {
            Ok(status) => status,
            Err(_) => return Err(abandon(child, HostError::IpWait)),
        };
        // 先检查退出状态，再读完管道，避免漏掉进程退出前最后写入的数据。
        if let Some(stdout) = &mut pipe {
            match read_bounded(stdout, &mut output) {
                Ok(true) => pipe = None,
                Ok(false) => {}
                Err(_) => return Err(abandon(child, HostError::IpOutput)),
            }
        }
        if let Some(status) = status {
            return Ok((status, output));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(abandon(child, HostError::IpDeadline));
        }
        let Some(pidfd) = &pidfd else {
            // 旧内核或受限环境无法使用 pidfd，保留有界轮询。
            std::thread::sleep(POLL.min(remaining));
            continue;
        };
        let mut events = [
            rustix::event::PollFd::new(pidfd, rustix::event::PollFlags::IN),
            rustix::event::PollFd::new(pidfd, rustix::event::PollFlags::IN),
        ];
        let count = if let Some(stdout) = &pipe {
            events[1] = rustix::event::PollFd::new(stdout, rustix::event::PollFlags::IN);
            2
        } else {
            1
        };
        let millis = remaining.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as u64;
        let timeout = Duration::from_millis(millis).try_into().expect("bounded timeout");
        if let Err(error) = rustix::event::poll(&mut events[..count], Some(&timeout))
            && error != rustix::io::Errno::INTR
        {
            return Err(abandon(child, HostError::IpWait));
        }
    }
}

fn set_nonblocking(pipe: &ChildStdout) -> Result<()> {
    let flags = rustix::fs::fcntl_getfl(pipe).map_err(|_| Error::Host(HostError::IpOutput))?;
    rustix::fs::fcntl_setfl(pipe, flags | rustix::fs::OFlags::NONBLOCK).map_err(|_| Error::Host(HostError::IpOutput))
}

/// 读到 EOF 返回 true，暂时无数据返回 false。输出超过上限时由调用方回收子进程。
fn read_bounded(pipe: &mut ChildStdout, output: &mut Vec<u8>) -> Result<bool> {
    let mut chunk = [0u8; 16 * 1024];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => return Ok(true),
            Ok(length) => {
                if output.len().saturating_add(length) > SNAPSHOT_LIMIT {
                    return Err(Error::Host(HostError::IpOutput));
                }
                output.extend_from_slice(&chunk[..length]);
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(false),
            Err(_) => return Err(Error::Host(HostError::IpOutput)),
        }
    }
}

/// Kills and reaps without leaving an unreaped child; the caller's reason is kept unless even the
/// reap fails.
fn abandon(child: &mut Child, primary: HostError) -> Error {
    let _ = child.kill();
    match child.wait() {
        Ok(_) => Error::Host(primary),
        Err(_) => Error::Host(HostError::IpReap),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pinned_elf_executes_without_inheriting_its_descriptor() {
        let file = File::open(std::env::current_exe().unwrap()).unwrap();
        assert!(
            rustix::io::fcntl_getfd(&file)
                .unwrap()
                .contains(rustix::io::FdFlags::CLOEXEC)
        );
        let mut child = Command::new(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .arg("--list")
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        assert!(
            supervise(&mut child, false, Instant::now() + Duration::from_secs(5))
                .unwrap()
                .0
                .success()
        );
    }

    fn set(names: &[&str]) -> BTreeSet<IpAddr> {
        names
            .iter()
            .map(|name| name.parse::<IpAddr>().expect("test address"))
            .collect()
    }

    fn words(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|part| (*part).to_owned()).collect()
    }

    /// Host prefixes for the test's route strings, so the same text can stay in the fixtures.
    fn prefixes(names: &[&str]) -> BTreeSet<CidrPrefix> {
        names
            .iter()
            .map(|name| {
                let (address, len) = name.split_once('/').unwrap_or((name, ""));
                let len = if len.is_empty() {
                    if address.contains(':') { 128 } else { 32 }
                } else {
                    len.parse().unwrap()
                };
                CidrPrefix::new(address.parse().unwrap(), len).unwrap()
            })
            .collect()
    }

    fn address_info(index: u32, address: &str, prefix_len: u8) -> AddressInfo {
        AddressInfo {
            index,
            ip: address.parse().expect("test address"),
            prefix_len,
            flags: Default::default(),
        }
    }

    fn link_snapshot(index: u32, name: &str, addresses: &[&str]) -> LinkSnapshot {
        LinkSnapshot {
            index,
            name: name.to_owned(),
            addresses: addresses
                .iter()
                .map(|text| {
                    let (address, len) = text.split_once('/').expect("test address prefix");
                    address_info(index, address, len.parse().expect("test prefix length"))
                })
                .collect(),
        }
    }

    fn route_info(dst: &str, dev: Option<u32>) -> RouteInfo {
        let ipv6 = dst.contains(':');
        let (destination, prefix_len) = if dst == "default" {
            (if ipv6 { "::" } else { "0.0.0.0" }.to_owned(), 0)
        } else {
            let (address, len) = dst.split_once('/').unwrap_or((dst, if ipv6 { "128" } else { "32" }));
            (address.to_owned(), len.parse().expect("test route length"))
        };
        RouteInfo {
            destination: destination.parse().expect("test route destination"),
            prefix_len,
            table: 254,
            kind: 1,
            protocol: 0,
            interface: dev,
            has_gateway: false,
            has_via: false,
            has_multipath: false,
            has_nhid: false,
            has_encap: false,
            has_source: false,
            has_tos: false,
        }
    }

    fn rule_snapshot(value: &Value) -> RuleSnapshot {
        RuleSnapshot::parse(value).expect("test rule snapshot")
    }

    fn accepted(addresses: &[&str], routes: &[&str], endpoints: &[&str]) -> Accepted {
        Accepted {
            pools: BTreeSet::new(),
            addresses: set(addresses),
            routes: prefixes(routes),
            peering_routes: BTreeSet::new(),
            masquerade: BTreeSet::new(),
            forward: false,
            endpoints: set(endpoints),
        }
    }

    /// 断言用标签：文档校验拒绝沿用 `Invalid` 的静态串，宿主失败取变体名。
    fn failure<T>(result: Result<T>) -> String {
        match result {
            Err(Error::Invalid(label)) => label.to_owned(),
            Err(Error::Host(reason)) => format!("{reason:?}"),
            Err(other) => panic!("expected a host or validation error, got {other:?}"),
            Ok(_) => panic!("expected a refusal"),
        }
    }

    fn frame(kind: u16, length: usize, index: Option<i32>) -> Vec<u8> {
        let mut message = vec![0u8; length];
        message[0..4].copy_from_slice(&(length as u32).to_ne_bytes());
        message[4..6].copy_from_slice(&kind.to_ne_bytes());
        if let Some(index) = index
            && length >= NLMSG_HEADER + IFINFOMSG
        {
            message[NLMSG_HEADER + 4..NLMSG_HEADER + 8].copy_from_slice(&index.to_ne_bytes());
        }
        message
    }

    fn link_frame(kind: u16, index: i32) -> Vec<u8> {
        frame(kind, NLMSG_HEADER + IFINFOMSG, Some(index))
    }

    fn control_frame(kind: u16) -> Vec<u8> {
        frame(kind, NLMSG_HEADER, None)
    }

    #[test]
    fn only_installs_need_the_extra_conflict_check() {
        for install in [
            vec!["-4", "address", "add", "10.7.0.1/32", "dev", "bee0"],
            vec!["-6", "address", "add", "fd00::1/128", "dev", "bee0", "nodad"],
            vec!["-4", "route", "add", "10.7.0.2/32", "dev", "bee0"],
            vec!["-6", "route", "add", "fd00::2/128", "dev", "bee0"],
        ] {
            assert!(installs(&words(&install)), "{install:?}");
        }
        for plain in [
            vec!["link", "set", "dev", "bee0", "up"],
            vec!["-4", "address", "del", "10.7.0.1/32", "dev", "bee0"],
            vec!["-6", "route", "del", "fd00::2/128", "dev", "bee0"],
        ] {
            assert!(!installs(&words(&plain)), "{plain:?}");
        }
    }

    #[test]
    fn only_the_fixed_single_host_argv_is_accepted() {
        let config = config("");
        let view = accepted(&["10.7.0.1", "fd00::1"], &["10.7.0.2", "fd00::2"], &["10.7.0.3"]);
        for allowed in [
            vec!["link", "set", "dev", "bee0", "up"],
            vec!["-4", "address", "add", "10.7.0.1/32", "dev", "bee0"],
            vec!["-6", "address", "add", "fd00::1/128", "dev", "bee0", "nodad"],
            vec!["-4", "address", "del", "10.7.0.1/32", "dev", "bee0"],
            vec!["-4", "route", "add", "10.7.0.2/32", "dev", "bee0"],
            vec!["-4", "route", "del", "10.7.0.2/32", "dev", "bee0"],
            vec!["-6", "route", "add", "fd00::2/128", "dev", "bee0"],
            vec!["-6", "route", "del", "fd00::2/128", "dev", "bee0"],
        ] {
            assert!(
                check_args(&config, &words(&allowed), Some(&view)).is_ok(),
                "{allowed:?}"
            );
        }
        for refused in [
            vec![],
            vec!["link", "set", "dev", "bee0", "down"],
            vec!["link", "set", "dev", "other0", "up"],
            vec!["link", "set", "dev", "bee0", "up", "mtu", "1400"],
            vec!["-4", "address", "replace", "10.7.0.1/32", "dev", "bee0"],
            vec!["-4", "route", "replace", "10.7.0.2/32", "dev", "bee0"],
            vec!["-4", "address", "change", "10.7.0.1/32", "dev", "bee0"],
            vec!["-4", "address", "flush", "10.7.0.1/32", "dev", "bee0"],
            vec!["-4", "route", "append", "10.7.0.2/32", "dev", "bee0"],
            vec!["-4", "address", "add", "10.7.0.0/24", "dev", "bee0"],
            // A prefix is a route only, never an address. `default` is refused so only the
            // canonical spelling can match the validated view; `0.0.0.0/0` is a well-formed
            // route and is refused below for being outside this view.
            vec!["-4", "route", "add", "default", "dev", "bee0"],
            vec!["-6", "route", "add", "default", "dev", "bee0"],
            vec!["-4", "address", "add", "10.7.0.1", "dev", "bee0"],
            vec!["-6", "address", "add", "fd00::1", "dev", "bee0"],
            vec!["-4", "route", "add", "10.7.0.2/32", "dev", "bee0", "table", "100"],
            vec!["-4", "route", "add", "10.7.0.2/32", "dev", "bee0", "metric", "10"],
            vec!["-4", "route", "add", "10.7.0.2/32", "dev", "bee0", "via", "10.7.0.9"],
            vec!["-4", "rule", "add", "from", "all", "lookup", "100"],
            vec!["rule", "add", "not", "lookup", "main"],
            vec!["-4", "address", "add", "fd00::1/128", "dev", "bee0"],
            vec!["-6", "address", "add", "10.7.0.1/32", "dev", "bee0"],
            vec!["-6", "route", "add", "10.7.0.2/32", "dev", "bee0"],
            vec!["-4", "address", "add", "fd00::1/64", "dev", "bee0"],
            vec![
                "-6",
                "address",
                "add",
                "fd00::1/128",
                "dev",
                "bee0",
                "nodad",
                "preferred_lft",
                "0",
            ],
            vec!["-4", "address", "add", "10.7.0.1/32", "dev", "bee0", "nodad"],
            vec!["-6", "route", "add", "fd00::2/128", "dev", "bee0", "nodad"],
            vec!["-6", "address", "del", "fd00::1/128", "dev", "bee0", "nodad"],
            vec!["-4", "address", "add", "10.7.0.1/32"],
            vec!["-4", "address", "add", "10.7.0.1/32", "dev", "other0"],
            vec!["-4", "route", "add", "10.7.0.2/32", "dev", "other0"],
            vec!["-4", "address", "add", "10.7.0.1/32/8", "dev", "bee0"],
        ] {
            assert_eq!(
                failure(check_args(&config, &words(&refused), Some(&view))),
                "CommandRefused",
                "{refused:?}"
            );
        }
        // A prefix outside the accepted view is refused as unplanned, not as malformed: the
        // shape is valid, the authority is missing.
        for unplanned in [
            vec!["-4", "route", "add", "10.7.0.0/24", "dev", "bee0"],
            vec!["-6", "route", "add", "fd00::/64", "dev", "bee0"],
            vec!["-4", "route", "add", "0.0.0.0/0", "dev", "bee0"],
        ] {
            assert_eq!(
                failure(check_args(&config, &words(&unplanned), Some(&view))),
                "RouteUnplanned",
                "{unplanned:?}"
            );
        }
        // The same shapes are accepted once the accepted view carries them, including a default.
        let gateway = accepted(&[], &["10.7.0.0/24", "fd00::/64", "0.0.0.0/0"], &[]);
        for planned in [
            vec!["-4", "route", "add", "10.7.0.0/24", "dev", "bee0"],
            vec!["-6", "route", "add", "fd00::/64", "dev", "bee0"],
            vec!["-4", "route", "add", "0.0.0.0/0", "dev", "bee0"],
            vec!["-4", "route", "del", "10.7.0.0/24", "dev", "bee0"],
            vec!["-4", "route", "show"],
            vec!["-6", "route", "show"],
        ] {
            assert!(
                check_args(&config, &words(&planned), Some(&gateway)).is_ok(),
                "{planned:?}"
            );
        }
    }

    #[test]
    fn adds_require_the_validated_view_and_never_an_endpoint() {
        let config = config("");
        // 10.7.0.3 is an endpoint that the view also claims as a local address.
        let view = accepted(&["10.7.0.1", "10.7.0.3"], &["10.7.0.2", "10.7.0.4"], &["10.7.0.3"]);
        assert_eq!(
            failure(check_args(
                &config,
                &words(&["-4", "address", "add", "10.7.0.9/32", "dev", "bee0"]),
                Some(&view)
            )),
            "AddressUnplanned"
        );
        assert_eq!(
            failure(check_args(
                &config,
                &words(&["-4", "route", "add", "10.7.0.9/32", "dev", "bee0"]),
                Some(&view)
            )),
            "RouteUnplanned"
        );
        assert_eq!(
            failure(check_args(
                &config,
                &words(&["-4", "address", "add", "10.7.0.3/32", "dev", "bee0"]),
                Some(&view)
            )),
            "EndpointConflict"
        );
        assert_eq!(
            failure(check_args(
                &config,
                &words(&["-6", "route", "add", "fd00::3/128", "dev", "bee0"]),
                Some(&accepted(&[], &["fd00::3"], &["fd00::3"]))
            )),
            "EndpointConflict"
        );
        // A withdrawal may address anything from the previous view, but an install may not run
        // before a view was validated at all.
        assert!(
            check_args(
                &config,
                &words(&["-4", "route", "del", "10.7.0.1/32", "dev", "bee0"]),
                None
            )
            .is_ok()
        );
        for install in [
            vec!["-4", "address", "add", "10.7.0.1/32", "dev", "bee0"],
            vec!["-4", "route", "add", "10.7.0.2/32", "dev", "bee0"],
        ] {
            assert_eq!(
                failure(check_args(&config, &words(&install), None)),
                "ViewNotValidated",
                "{install:?}"
            );
        }
    }

    fn config(extra: &str) -> Config {
        Config::parse(
            format!(
                "\
tun_name = 'bee0'
tun_gso = false
allowed_prefixes = ['10.7.0.0/16', '10.8.0.0/16', 'fd42:6::/64']
{extra}"
            )
            .as_bytes(),
        )
        .unwrap()
    }

    const COEXIST: &str = "\
[[coexist]]
fwmark = 0x80000
mask = 0xff0000
priority = 5200";

    #[test]
    fn rule_argv_is_limited_to_the_configured_mark_and_exact_family_prefix() {
        let config = config(COEXIST);
        for family in ["-4", "-6"] {
            assert!(check_args(&config, &words(&["-j", family, "rule", "show"]), None).is_ok());
            for rule in rules(&config, family) {
                for operation in ["add", "del"] {
                    assert!(check_args(&config, &rule.args(operation), None).is_ok());
                }
            }
        }
        let valid = rules(&config, "-4").next().unwrap().args("add");
        for (index, value) in [
            (0, "-6"),
            (0, "-0"),
            (2, "replace"),
            (2, "flush"),
            (3, "priority"),
            (4, "05200"),
            (4, "32766"),
            (5, "table"),
            (6, "0x80000/0"),
            (6, "0x80000/0xff0001"),
            (6, "0x90000/0xff0000"),
            (7, "from"),
            (8, "0.0.0.0/0"),
            (8, "10.0.0.0/8"),
            (8, "10.7.1.0/24"),
            (8, "10.9.0.0/16"),
            (8, "fd42:6::/64"),
            (9, "unreachable"),
        ] {
            let mut wrong = valid.clone();
            wrong[index] = value.to_owned();
            assert_eq!(
                failure(check_args(&config, &wrong, None)),
                "CommandRefused",
                "{wrong:?}"
            );
        }
        for wrong in [
            words(&["-j", "-4", "rule", "flush"]),
            words(&["-4", "rule", "show"]),
            words(&["-j", "-4", "rule", "show", "pref", "5200"]),
            valid.iter().cloned().chain(words(&["iif", "lo"])).collect(),
        ] {
            assert_eq!(failure(check_args(&config, &wrong, None)), "CommandRefused");
        }
    }

    #[test]
    fn rule_snapshot_accepts_both_iproute_formats_and_refuses_ambiguous_priorities() {
        use serde_json::json;
        let config = config(COEXIST);
        let desired: Vec<_> = rules(&config, "-4").collect();
        let first = json!({"priority":5200,"src":"all","dst":"10.7.0.0","dstlen":16,
            "fwmark":"0x80000","fwmask":"0xff0000","action":"prohibit"});
        let second = json!({"priority":5200,"src":"all","dst":"10.8.0.0/16",
            "fwmark":"0x80000","fwmask":"0xff0000","action":"prohibit"});
        let foreign = json!({"priority":5210,"src":"all","table":"main"});
        assert_eq!(
            existing_rules(&desired, &rule_snapshot(&json!([first, foreign, second]))).unwrap(),
            desired
        );
        for (field, value) in [
            ("iif", json!("eth0")),
            ("src", json!("10.1.0.0/16")),
            ("dstlen", json!(24)),
            ("action", json!("unreachable")),
            ("fwmark", json!("0x90000")),
            ("fwmask", json!(null)),
        ] {
            let mut wrong = first.clone();
            wrong[field] = value;
            assert_eq!(
                failure(existing_rules(&desired, &rule_snapshot(&json!([wrong])))),
                "CoexistRuleConflict"
            );
        }
        assert_eq!(
            failure(existing_rules(&desired, &rule_snapshot(&json!([first, first])))),
            "CoexistRuleConflict"
        );
        assert_eq!(failure(RuleSnapshot::parse(&json!({}))), "SnapshotMalformed");
    }

    #[test]
    #[ignore = "requires root and a fresh unshare --net namespace with /dev/net/tun"]
    fn coexist_kernel_rules_block_only_marked_destinations_and_preserve_manual_rules() {
        let parent = std::env::var("BEE_TEST_PARENT_NETNS").unwrap();
        assert_ne!(
            parent,
            std::fs::read_link("/proc/self/ns/net").unwrap().to_str().unwrap()
        );
        let ip = |args: &[&str]| {
            let output = Command::new(ip_path()).env_clear().args(args).output().unwrap();
            assert!(
                output.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            output.stdout
        };
        ip(&[
            "-4",
            "rule",
            "add",
            "pref",
            "5200",
            "fwmark",
            "0x80000/0xff0000",
            "to",
            "10.7.0.0/16",
            "prohibit",
        ]);
        let before_v4 = ip(&["-j", "-4", "rule", "show"]);
        let before_v6 = ip(&["-j", "-6", "rule", "show"]);
        let deadline = || Instant::now() + super::super::TIMEOUT;

        // A foreign rule at a requested priority in the other family prevents all writes.
        ip(&["-6", "rule", "add", "pref", "5200", "table", "main"]);
        assert_eq!(
            failure(Resource::create(
                config(COEXIST),
                bee_core::packetizer::DEFAULT_INNER_MTU,
                deadline()
            )),
            "CoexistRuleConflict"
        );
        assert_eq!(ip(&["-j", "-4", "rule", "show"]), before_v4);
        ip(&["-6", "rule", "del", "pref", "5200", "table", "main"]);

        let (mut resource, file) =
            Resource::create(config(COEXIST), bee_core::packetizer::DEFAULT_INNER_MTU, deadline()).unwrap();
        assert_eq!(resource.owned_rules.len(), 2);
        let current_v4 = ip(&["-j", "-4", "rule", "show"]);
        let current_v6 = ip(&["-j", "-6", "rule", "show"]);
        resource.ensure_coexist(deadline()).unwrap();
        assert_eq!(resource.owned_rules.len(), 2);
        assert_eq!(ip(&["-j", "-4", "rule", "show"]), current_v4);
        assert_eq!(ip(&["-j", "-6", "rule", "show"]), current_v6);

        ip(&["link", "set", "dev", "bee0", "up"]);
        for (family, prefix, inside, outside) in [
            ("-4", "10.8.0.0/16", "10.8.0.1", "10.9.0.1"),
            ("-6", "fd42:6::/64", "fd42:6::1", "fd42:7::1"),
        ] {
            ip(&[
                family,
                "address",
                "add",
                if family == "-4" {
                    "10.99.0.1/32"
                } else {
                    "fd42:99::1/128"
                },
                "dev",
                "bee0",
            ]);
            ip(&[family, "route", "add", prefix, "dev", "bee0"]);
            ip(&[family, "route", "add", "default", "dev", "bee0"]);
            ip(&[family, "route", "get", inside]);
            ip(&[family, "route", "get", outside, "mark", "0x80000"]);
            let output = Command::new(ip_path())
                .env_clear()
                .args([family, "route", "get", inside, "mark", "0x80001"])
                .output()
                .unwrap();
            assert!(!output.status.success());
            assert!(String::from_utf8_lossy(&output.stderr).contains("Permission denied"));
        }

        drop(file); // Cleanup must still work after the interface has disappeared.
        drop(resource);
        assert_eq!(ip(&["-j", "-4", "rule", "show"]), before_v4);
        assert_eq!(ip(&["-j", "-6", "rule", "show"]), before_v6);
    }

    #[test]
    fn prefix_coverage_masks_host_and_bare_forms() {
        let v4 = |address: &str, bits: u8| (address.parse().unwrap(), bits);
        let v6 = |address: &str, bits: u8| (address.parse().unwrap(), bits);
        assert!(covers(v4("10.0.0.0", 8), "10.1.2.3".parse().unwrap()));
        assert!(!covers(v4("10.0.0.0", 8), "11.1.2.3".parse().unwrap()));
        assert!(covers(v4("10.9.9.9", 32), "10.9.9.9".parse().unwrap()));
        assert!(!covers(v4("10.9.9.9", 32), "10.9.9.8".parse().unwrap()));
        assert!(covers(v6("fd00::", 8), "fd12::1".parse().unwrap()));
        assert!(!covers(v6("fd00::", 8), "fe80::1".parse().unwrap()));
        assert!(covers(v6("fd00::1", 128), "fd00::1".parse().unwrap()));
        assert!(!covers(v6("fd00::1", 128), "fd00::2".parse().unwrap()));
        // A zero-length prefix covers its family without shifting by the full width.
        assert!(covers(v4("0.0.0.0", 0), "10.0.0.1".parse().unwrap()));
        assert!(covers(v6("::", 0), "fd00::1".parse().unwrap()));
        assert!(!covers(v4("10.0.0.0", 8), "fd00::1".parse().unwrap()));
    }

    type Prefixes = Vec<(IpAddr, u8)>;

    fn snapshot() -> (BTreeSet<IpAddr>, Prefixes, Prefixes) {
        let links = vec![
            link_snapshot(1, "lo", &["127.0.0.1/8", "::1/128"]),
            link_snapshot(4, "bee0", &["10.7.0.1/32"]),
            link_snapshot(5, "lan0", &["192.168.1.5/24"]),
        ];
        let v4 = vec![
            RouteInfo {
                has_gateway: true,
                ..route_info("default", Some(5))
            },
            route_info("0.0.0.0/0", Some(6)),
            route_info("192.168.1.0/24", Some(5)),
            route_info("10.7.0.0/32", Some(4)),
            route_info("10.99.0.9", Some(7)),
            // Other tables are listed by `table all` and are still coverage.
            RouteInfo {
                table: 100,
                ..route_info("198.18.0.0/15", Some(8))
            },
            // Address-derived entries describe no forwarding prefix.
            RouteInfo {
                kind: 2,
                ..route_info("192.168.1.5", Some(5))
            },
            RouteInfo {
                kind: 3,
                ..route_info("192.168.1.255", Some(5))
            },
        ];
        let v6 = vec![
            route_info("::/0", Some(5)),
            route_info("fd00:99::/64", Some(9)),
            route_info("fdff::1/128", Some(4)),
        ];
        let addresses = addresses_of(4, &links).expect("address snapshot");
        (
            addresses,
            routes_of(Some(4), &v4, false).expect("ipv4 route snapshot"),
            routes_of(Some(4), &v6, true).expect("ipv6 route snapshot"),
        )
    }

    #[test]
    fn host_tools_need_ambient_capability_or_root_exec_capability() {
        assert!(!child_receives_net_admin(false, false, 0, true));
        assert!(child_receives_net_admin(false, true, 0, true));
        assert!(child_receives_net_admin(true, false, 0, true));
        assert!(!child_receives_net_admin(true, false, 0, false));
        assert!(!child_receives_net_admin(true, false, 1, true));
        assert!(!child_receives_net_admin(true, false, -1, true));
    }

    #[test]
    fn a_deleted_host_route_or_address_is_no_longer_materialized() {
        let addresses = set(&["10.7.0.1", "fd00::1"]);
        let routes = prefixes(&["10.7.0.2", "fd00::2"]);
        let mut snapshot = Snapshot {
            links: vec![link_snapshot(4, "bee0", &["10.7.0.1/32", "fd00::1/128"])],
            v4: vec![route_info("10.7.0.2", Some(4))],
            v6: vec![route_info("fd00::2", Some(4))],
        };
        assert!(
            snapshot
                .contains(4, "bee0", &addresses, &routes, &BTreeSet::new(), None)
                .unwrap()
        );
        snapshot.v4.push(route_info("10.7.0.0/16", Some(4)));
        assert!(
            !snapshot
                .contains(4, "bee0", &addresses, &routes, &BTreeSet::new(), None)
                .unwrap(),
            "撤回的聚合前缀仍在主表"
        );
        snapshot.v4.pop();
        let gateway = super::super::guest::GatewayRoutes::default();
        let _live = gateway.check_stale_release("10.7.128.4".parse().unwrap());
        let deadline = Instant::now() + super::super::TIMEOUT;
        let owned = gateway.snapshot(deadline).unwrap().1;
        assert_eq!(
            failure(snapshot.check_returns(&owned, &routes, &addresses, &mut Observation::default(), deadline)),
            "GuestTunLost"
        );
        let row = serde_json::json!({"dev":"guest0", "prefsrc":"10.7.0.1", "metric":7});
        let source = Some("10.7.0.1".parse().unwrap());
        assert!(matches_return(&row, "guest0", source, 7));
        assert!(!matches_return(&row, "guest1", source, 7));
        assert!(!matches_return(&row, "guest0", Some("10.7.0.2".parse().unwrap()), 7));
        assert!(!matches_return(&row, "guest0", source, 8));
        let observed = snapshot.v6.clone();
        for replacement in [
            vec![],
            vec![RouteInfo {
                table: 100,
                ..route_info("fd00::2", Some(4))
            }],
            vec![RouteInfo {
                has_gateway: true,
                ..route_info("fd00::2", Some(4))
            }],
        ] {
            snapshot.v6 = replacement;
            assert!(
                !snapshot
                    .contains(4, "bee0", &addresses, &routes, &BTreeSet::new(), None)
                    .unwrap()
            );
        }
        snapshot.v6 = observed;
        snapshot.links[0].addresses.pop();
        assert!(
            !snapshot
                .contains(4, "bee0", &addresses, &routes, &BTreeSet::new(), None)
                .unwrap()
        );
    }

    #[test]
    fn guest_binding_refuses_host_routes_in_any_table_before_install() {
        let remote = "10.240.1.2".parse().unwrap();
        let mut full = vec![
            RouteInfo {
                table: 100,
                ..route_info("10.8.0.0/16", Some(6))
            };
            bee_interface::ROUTE_DUMP_CAPACITY
        ];
        assert_eq!(
            failure(super::super::guest::check_return_slot(&full, remote)),
            "RouteLimit"
        );
        full.pop();
        assert!(super::super::guest::check_return_slot(&full, remote).is_ok());
        full[0] = route_info("10.240.1.2", Some(8));
        assert_eq!(
            failure(super::super::guest::check_return_slot(&full, remote)),
            "RouteConflict"
        );
        let config = Config::defaults().unwrap();
        let addresses = set(&["10.240.1.3", "fd42:7::3"]);
        let routes = prefixes(&["10.240.1.2", "fd42:7::2"]);
        let mut snapshot = Snapshot {
            links: vec![],
            v4: vec![route_info("default", Some(6))],
            v6: vec![],
        };
        let check =
            |snapshot: &Snapshot| check_guest_snapshot(snapshot, &config, &addresses, &routes, &BTreeSet::new());
        check(&snapshot).unwrap();
        snapshot.v4 = vec![RouteInfo {
            table: 100,
            ..route_info("10.240.0.0/16", Some(5))
        }];
        assert_eq!(failure(check(&snapshot)), "RouteConflict");
        snapshot.v4 = vec![];
        snapshot.v6 = vec![RouteInfo {
            kind: 2,
            table: 255,
            ..route_info("fd42:7::/64", Some(1))
        }];
        assert_eq!(failure(check(&snapshot)), "RouteConflict");
        snapshot.v6 = vec![];
        assert_eq!(
            failure(check_guest_snapshot(
                &snapshot,
                &config,
                &addresses,
                &routes,
                &set(&["fd42:7::2"])
            )),
            "EndpointConflict"
        );
        assert_eq!(
            failure(check_guest_snapshot(
                &snapshot,
                &config,
                &addresses,
                &prefixes(&["10.9.0.2"]),
                &BTreeSet::new()
            )),
            "HOST_GUEST_ADDRESS_OUTSIDE"
        );
    }

    #[test]
    fn snapshots_expose_foreign_objects_only() {
        let (foreign, v4, v6) = snapshot();
        assert_eq!(foreign, set(&["127.0.0.1", "::1", "192.168.1.5"]));
        assert_eq!(
            v4,
            vec![
                ("192.168.1.0".parse().unwrap(), 24u8),
                ("10.99.0.9".parse().unwrap(), 32u8),
                ("198.18.0.0".parse().unwrap(), 15u8),
            ]
        );
        assert_eq!(v6, vec![("fd00:99::".parse().unwrap(), 64u8)]);
        // The default route never counts as coverage, and the recorded device's own prefixes are
        // never foreign.
        assert!(!v4.iter().chain(v6.iter()).any(|prefix| prefix.1 == 0));
        assert!(
            !v4.iter()
                .chain(v6.iter())
                .any(|&prefix| covers(prefix, "10.7.0.1".parse().unwrap()))
        );
    }

    #[test]
    fn conflicts_ignore_only_own_objects_and_refuse_everything_else() {
        let (foreign, v4, v6) = snapshot();
        let observation = Observation {
            local: foreign,
            routes: v4.into_iter().chain(v6).collect(),
            tables: BTreeSet::new(),
        };
        let empty = BTreeSet::new();
        let no_routes: BTreeSet<CidrPrefix> = BTreeSet::new();
        let no_masquerade: BTreeSet<CidrPrefix> = BTreeSet::new();
        assert!(
            conflicts(
                &observation,
                &set(&["10.7.0.1", "fd00::1"]),
                // fdff::1/128 is this instance's own host route on the recorded device.
                &prefixes(&["10.7.0.2", "fd00::2", "fdff::1"]),
                &no_masquerade,
                &empty
            )
            .is_ok()
        );
        // An address of another interface, here the LAN address the default route uses.
        assert_eq!(
            failure(conflicts(
                &observation,
                &set(&["192.168.1.5"]),
                &no_routes,
                &no_masquerade,
                &empty
            )),
            "LocalConflict"
        );
        // A LAN prefix of another interface, another VPN's prefix and a policy-table prefix are
        // all coverage.
        for covered in ["192.168.1.60", "fd00:99::2", "198.18.1.1"] {
            assert_eq!(
                failure(conflicts(
                    &observation,
                    &empty,
                    &prefixes(&[covered]),
                    &no_masquerade,
                    &empty
                )),
                "RouteConflict",
                "{covered}"
            );
        }
        // A foreign host route without an explicit prefix length still covers its own address.
        assert_eq!(
            failure(conflicts(
                &observation,
                &empty,
                &prefixes(&["10.99.0.9"]),
                &no_masquerade,
                &empty
            )),
            "RouteConflict"
        );
        // A prefix in another routing table is still a coverage conflict.
        let policy_table = Observation {
            local: BTreeSet::new(),
            routes: vec![("198.18.0.0".parse().unwrap(), 15u8)],
            tables: BTreeSet::new(),
        };
        assert_eq!(
            failure(conflicts(
                &policy_table,
                &set(&["198.18.1.1"]),
                &no_routes,
                &no_masquerade,
                &empty
            )),
            "RouteConflict"
        );
        // The endpoint snapshot is part of the same check.
        assert_eq!(
            failure(conflicts(
                &observation,
                &empty,
                &prefixes(&["10.7.0.2"]),
                &no_masquerade,
                &set(&["10.7.0.2"])
            )),
            "EndpointConflict"
        );
    }

    /// A masqueraded prefix is the gateway's *own* LAN: it must overlap this host's address and
    /// that LAN's connected route, so the local-address and foreign-route checks cannot apply to
    /// it. What does apply is the endpoint check, because an endpoint is a real socket this host
    /// serves, never a network the gateway forwards.
    #[test]
    fn a_masqueraded_prefix_is_a_lan_not_a_foreign_route() {
        let (foreign, v4, v6) = snapshot();
        let observation = Observation {
            local: foreign,
            routes: v4.into_iter().chain(v6).collect(),
            tables: BTreeSet::new(),
        };
        let empty = BTreeSet::new();
        let no_routes: BTreeSet<CidrPrefix> = BTreeSet::new();
        // The normal gateway shape: the prefix contains another interface's address and overlaps
        // a connected route, and that is exactly what makes it a LAN rather than a conflict.
        assert!(
            conflicts(&observation, &empty, &no_routes, &prefixes(&["192.168.1.0/24"]), &empty).is_ok(),
            "a gateway's own LAN must not be refused as a local conflict"
        );
        // An endpoint inside it is still a conflict: that socket is this host's own listener.
        assert_eq!(
            failure(conflicts(
                &observation,
                &empty,
                &no_routes,
                &prefixes(&["192.168.1.0/24"]),
                &set(&["192.168.1.5"])
            )),
            "EndpointConflict"
        );
    }

    #[test]
    fn only_forwarding_routes_from_other_tables_are_coverage() {
        // Address-derived types describe an address, not a prefix.
        for kind in [2u8, 3, 4, 10] {
            let routes = vec![RouteInfo {
                kind,
                ..route_info("10.7.0.9", Some(5))
            }];
            assert!(
                routes_of(Some(4), &routes, false)
                    .expect("address-derived route")
                    .is_empty(),
                "{kind}"
            );
        }
        // The local table is likewise an address view, never a forwarding prefix.
        let local_table = vec![RouteInfo {
            table: 255,
            ..route_info("10.7.0.9", Some(5))
        }];
        assert!(routes_of(Some(4), &local_table, false).unwrap().is_empty());
        // Every forwarding type that captures its prefix is coverage, including the ones that drop
        // traffic. `throw` does not capture it and is asserted separately.
        for kind in [1u8, 5, 7, 6, 8] {
            let routes = vec![RouteInfo {
                kind,
                ..route_info("10.7.0.0/24", Some(5))
            }];
            assert_eq!(
                routes_of(Some(4), &routes, false).expect("forwarding route"),
                vec![("10.7.0.0".parse().unwrap(), 24u8)],
                "{kind}"
            );
        }
    }

    #[test]
    fn bee_private_table_routes_only_skip_member_main_conflict_check() {
        let marked = vec![RouteInfo {
            table: 100,
            protocol: 66,
            ..route_info("10.97.0.0/16", Some(6))
        }];
        let unmarked = vec![RouteInfo {
            table: 100,
            protocol: 0,
            ..route_info("10.97.0.0/16", Some(6))
        }];
        assert!(
            routes_of(Some(4), &marked, false).unwrap().is_empty(),
            "another Bee instance's marked private table route is not main coverage"
        );
        assert_eq!(
            routes_of(Some(4), &unmarked, false).unwrap(),
            vec![("10.97.0.0".parse::<IpAddr>().unwrap(), 16u8)],
            "an external policy-table route still conflicts with main routes"
        );
        assert_eq!(
            routes_of(None, &marked, false).unwrap().len(),
            1,
            "guest checks still see marked private-table routes"
        );
    }

    #[test]
    fn a_throw_rule_never_captures_the_mirrored_prefix() {
        // The shape a policy table reports for a mirror of this instance's own /128: host routes
        // are printed without a prefix length, the type is explicit and it names the loopback.
        let mirrored = vec![
            RouteInfo {
                kind: 9,
                table: 220,
                ..route_info("fd00::2", Some(1))
            },
            route_info("fd00:99::/64", Some(10)),
        ];
        let captured = routes_of(Some(4), &mirrored, true).expect("route snapshot");
        assert_eq!(captured, vec![("fd00:99::".parse().unwrap(), 64u8)]);
        let observation = Observation {
            local: BTreeSet::new(),
            routes: captured,
            tables: BTreeSet::new(),
        };
        let empty = BTreeSet::new();
        let no_routes: BTreeSet<CidrPrefix> = BTreeSet::new();
        let no_masquerade: BTreeSet<CidrPrefix> = BTreeSet::new();
        // The mirrored host route is installable as an address and as a route of its own table.
        assert!(conflicts(&observation, &set(&["fd00::2"]), &no_routes, &no_masquerade, &empty).is_ok());
        assert!(conflicts(&observation, &empty, &prefixes(&["fd00::2"]), &no_masquerade, &empty).is_ok());
        // The capturing prefix of the same snapshot still refuses, so only `throw` was dropped.
        assert_eq!(
            failure(conflicts(
                &observation,
                &set(&["fd00:99::5"]),
                &no_routes,
                &no_masquerade,
                &empty
            )),
            "RouteConflict"
        );
        // The same /128 written as a forwarding or a terminating rule keeps its coverage: next to
        // the `throw`, only the `throw` is ignored and that other rule still refuses.
        for kind in [1u8, 5, 7, 6, 8] {
            let beside = vec![
                RouteInfo {
                    kind: 9,
                    table: 220,
                    ..route_info("fd00::2", Some(1))
                },
                RouteInfo {
                    kind,
                    table: 210,
                    ..route_info("fd00::2", Some(11))
                },
            ];
            let observation = Observation {
                local: BTreeSet::new(),
                routes: routes_of(Some(4), &beside, true).expect("mixed snapshot"),
                tables: BTreeSet::new(),
            };
            assert_eq!(
                failure(conflicts(
                    &observation,
                    &set(&["fd00::2"]),
                    &no_routes,
                    &no_masquerade,
                    &empty
                )),
                "RouteConflict",
                "{kind}"
            );
            assert_eq!(
                failure(conflicts(
                    &observation,
                    &empty,
                    &prefixes(&["fd00::2"]),
                    &no_masquerade,
                    &empty
                )),
                "RouteConflict",
                "{kind}"
            );
        }
    }

    #[test]
    fn malformed_snapshots_are_refused() {
        for kind in [0u8, 11, 255] {
            assert_eq!(failure(RouteKind::from_code(kind)), "SnapshotMalformed", "{kind}");
        }
        let v6 = route_info("fd00::/8", Some(5));
        assert_eq!(failure(route_destination(&v6, false)), "SnapshotMalformed");
        let v4 = route_info("10.0.0.0/8", Some(5));
        assert_eq!(failure(route_destination(&v4, true)), "SnapshotMalformed");
        let invalid_v4 = RouteInfo {
            prefix_len: 33,
            ..route_info("10.0.0.0", Some(5))
        };
        assert_eq!(failure(route_destination(&invalid_v4, false)), "SnapshotMalformed");
        let invalid_v6 = RouteInfo {
            prefix_len: 129,
            ..route_info("fd00::", Some(5))
        };
        assert_eq!(failure(route_destination(&invalid_v6, true)), "SnapshotMalformed");
        let unknown = RouteInfo {
            kind: 99,
            ..route_info("10.0.0.0/8", Some(5))
        };
        assert_eq!(failure(routes_of(Some(4), &[unknown], false)), "SnapshotMalformed");
        let wrong_family = vec![route_info("fd00::/8", Some(5))];
        assert_eq!(failure(routes_of(Some(4), &wrong_family, false)), "SnapshotMalformed");
    }

    #[test]
    fn link_frames_refuse_removal_overflow_and_malformed_datagrams() {
        let ours = 7u32;
        assert!(scan_links(ours, &[]).is_ok());
        assert!(scan_links(ours, &link_frame(RTM_NEWLINK, 7)).is_ok());
        assert!(scan_links(ours, &link_frame(RTM_NEWLINK, 8)).is_ok());
        assert!(scan_links(ours, &link_frame(RTM_DELLINK, 8)).is_ok());
        assert!(scan_links(ours, &control_frame(NLMSG_NOOP)).is_ok());
        assert!(scan_links(ours, &control_frame(NLMSG_DONE)).is_ok());
        // Several messages in one datagram, with the padding a short frame needs.
        let mut batch = frame(NLMSG_NOOP, 17, None);
        batch.resize(20, 0);
        batch.extend_from_slice(&link_frame(RTM_NEWLINK, 7));
        batch.extend_from_slice(&control_frame(NLMSG_DONE));
        assert!(scan_links(ours, &batch).is_ok());
        // The recorded device is gone: never re-attach to a same-name replacement.
        assert_eq!(failure(scan_links(ours, &link_frame(RTM_DELLINK, 7))), "LinkRemoved");
        assert_eq!(failure(scan_links(ours, &control_frame(NLMSG_OVERRUN))), "LinkOverrun");
        assert_eq!(failure(scan_links(ours, &control_frame(NLMSG_ERROR))), "LinkError");
        assert_eq!(failure(scan_links(ours, &control_frame(99))), "LinkMalformed");
        assert_eq!(failure(scan_links(ours, &link_frame(RTM_DELLINK, -1))), "LinkMalformed");
        // A message that claims more bytes than the datagram carries is never parsed as complete.
        let mut overrun = link_frame(RTM_NEWLINK, 7);
        overrun[0..4].copy_from_slice(&9_999u32.to_ne_bytes());
        assert_eq!(failure(scan_links(ours, &overrun)), "LinkTruncated");
        assert_eq!(failure(scan_links(ours, &[0u8; 8])), "LinkTruncated");
        // A frame shorter than the header it names, and one too short to carry an ifinfomsg.
        let mut short = link_frame(RTM_NEWLINK, 7);
        short[0..4].copy_from_slice(&15u32.to_ne_bytes());
        assert_eq!(failure(scan_links(ours, &short)), "LinkMalformed");
        let mut header_only = link_frame(RTM_NEWLINK, 7);
        header_only.truncate(NLMSG_HEADER + IFINFOMSG - 4);
        header_only[0..4].copy_from_slice(&((NLMSG_HEADER + IFINFOMSG - 4) as u32).to_ne_bytes());
        assert_eq!(failure(scan_links(ours, &header_only)), "LinkTruncated");
    }

    fn loopback_resource() -> Resource {
        let name = String::from("lo");
        let index = index_of(&name).unwrap();
        let mut config = config("");
        config.tun_name = name.clone();
        Resource {
            name,
            index,
            netns: netns().unwrap(),
            watcher: watch().unwrap(),
            pin: File::open(ip_path()).unwrap(),
            nft: File::open(nft_path()).unwrap(),
            config,
            nat_marker: "test-nat".to_owned(),
            closed: true,
            owned_rules: Vec::new(),
            owned_policy_rules: BTreeSet::new(),
            state: Mutex::new(State {
                dead: false,
                forwarding_written: BTreeSet::new(),
                accepted: Some(Accepted {
                    pools: BTreeSet::new(),
                    addresses: set(&["10.7.0.1"]),
                    routes: prefixes(&["10.7.0.2/32"]),
                    peering_routes: BTreeSet::new(),
                    masquerade: BTreeSet::new(),
                    forward: false,
                    endpoints: set(&[]),
                }),
            }),
        }
    }

    #[test]
    fn host_identity_rechecks_the_index_and_keeps_a_failed_device_closed() {
        let mut resource = loopback_resource();
        resource.check().unwrap();
        let index = resource.index;
        resource.index = index + 1;
        assert!(matches!(resource.check(), Err(Error::Host(HostError::TunIndex))));
        resource.index = index;
        assert!(matches!(resource.check(), Err(Error::Host(HostError::TunLost))));
    }

    /// The argv shapes the helper actually emits are subcommands — `["link","set",…]`,
    /// `["-4","address","add",…]` — never a program path. A check comparing `args[0]` with the
    /// pinned `ip` path therefore refused every request, and testing `check_args` alone could not
    /// catch it: `check_args` was always the correct half.
    ///
    /// This drives `run()` itself, the function that had the defect, with the real pinned `ip`
    /// and the real `lo` interface. Nothing needs root: the point is which error comes back. A
    /// gate that refuses returns HOST_COMMAND_REFUSED before any child exists; an accepted shape
    /// reaches `execve`, so it can only come back Ok or with the child's own exit code
    /// (e.g. EPERM for a link write). Those are the only two outcomes a spawned
    /// child can produce, which is what makes "the gate passed" observable.
    #[test]
    fn run_drives_the_three_subcommand_shapes_without_refusing() {
        let resource = loopback_resource();
        let deadline = Instant::now() + Duration::from_secs(10);
        for (operation, argv) in [
            (HostError::OwnedIpLinkUp, vec!["link", "set", "dev", "lo", "up"]),
            (
                HostError::OwnedIpAddressAdd,
                vec!["-4", "address", "add", "10.7.0.1/32", "dev", "lo"],
            ),
            (
                HostError::OwnedIpRouteAdd,
                vec!["-4", "route", "add", "10.7.0.2/32", "dev", "lo"],
            ),
        ] {
            let result = resource.run(operation, &words(&argv), deadline);
            // The regression refused all three before anything was spawned.
            assert!(
                !matches!(&result, Err(Error::Host(HostError::CommandRefused))),
                "{argv:?} must reach the pinned executable, got {result:?}"
            );
            // Reaching exec is the claim: either it ran and succeeded, or it ran and the child
            // reported its own failure. A spawn failure would be HOST_IP_SPAWN, and a missing or
            // replaced object HOST_TUN_*, neither of which may appear here.
            assert!(
                result.is_ok() || matches!(&result, Err(Error::Host(reason)) if *reason == operation),
                "{argv:?} must reach a child, got {result:?}"
            );
        }
        // The gates still reject a shape the helper never emits, so the loop above is not
        // passing merely because everything is accepted.
        assert!(matches!(
            resource.run(
                HostError::OwnedIpLinkUp,
                &words(&["link", "set", "dev", "other0", "up"]),
                deadline
            ),
            Err(Error::Host(HostError::CommandRefused))
        ));
    }

    /// The forwarding switches are process-global: a value this instance wrote outlives its
    /// device, and only a switch this instance turned on may be put back. A switch that was
    /// already 1 belongs to the administrator, so restoring it would silently disable forwarding
    /// nothing here is responsible for.
    ///
    /// The decision is a pure function over the observed value so it can be pinned without a
    /// writable procfs; `enable_forwarding` uses the same predicate to decide what to write.
    #[test]
    fn only_a_switch_this_instance_enabled_is_restored() {
        // A switch already on is neither written nor recorded.
        assert!(!needs_enable("1"));
        // Anything else (0, or a value we could not read as 1) is written and recorded.
        assert!(needs_enable("0"));
        assert!(needs_enable(""));
        assert!(needs_enable(" 0 "));
        // Trailing whitespace on an already-on switch still counts as on.
        assert!(!needs_enable("1\n"));

        // Restoring puts back only recorded switches, and only while they are still 1.
        assert!(should_restore(true, "1"));
        assert!(should_restore(true, "1\n"));
        // Not recorded: never touched, whatever the value.
        assert!(!should_restore(false, "1"));
        // Recorded, but something else changed it: leave that decision alone.
        assert!(!should_restore(true, "0"));
        assert!(!should_restore(true, ""));
    }

    /// Only an install needs a runnable member. Inspection and teardown run while stopping, which
    /// is what lets `Drop` delete `inet bee_nat` after the stop signal.
    ///
    #[test]
    #[ignore = "requires root and a fresh unshare --net namespace with /dev/net/tun"]
    fn peering_policy_kernel_rules_prefer_main_and_clean_up() {
        let parent = std::env::var("BEE_TEST_PARENT_NETNS").unwrap();
        assert_ne!(
            parent,
            std::fs::read_link("/proc/self/ns/net").unwrap().to_str().unwrap()
        );
        let ip = |args: &[&str]| {
            let output = Command::new(ip_path()).env_clear().args(args).output().unwrap();
            assert!(
                output.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            output.stdout
        };
        let config = Config::parse(
            b"tun_name = 'bee0'\nallowed_prefixes = ['10.7.0.0/16', '10.99.0.0/16']\n\
              [peering_routing]\ntable = 100\nsource_priority = 10000\nfallback_priority = 10256\n",
        )
        .unwrap();
        let deadline = || Instant::now() + super::super::TIMEOUT;
        // 内核已接受请求，但调用者只收到超时；同目的、不同代次的路由必须保留。
        ip(&["link", "set", "lo", "up"]);
        let device = super::super::guest::Device::open("lo").unwrap();
        let guest = "10.240.1.5".parse().unwrap();
        let result = super::super::guest::Network::install_return(device, guest, None, &config, |args| {
            ip(&args.iter().map(String::as_str).collect::<Vec<_>>());
            ip(&[
                "route",
                "add",
                "10.240.1.5/32",
                "dev",
                "lo",
                "proto",
                "67",
                "metric",
                "8000",
            ]);
            Err(Error::Host(HostError::GuestOwnedNetworkCommandTimeout))
        });
        assert!(matches!(
            result,
            Err(Error::Host(HostError::GuestOwnedNetworkCommandTimeout))
        ));
        let remaining: Value = serde_json::from_slice(&ip(&["-j", "route", "show", "exact", "10.240.1.5/32"])).unwrap();
        assert_eq!(remaining.as_array().unwrap().len(), 1, "超时后本代路由仍在");
        assert_eq!(remaining[0]["metric"], 8000);
        ip(&[
            "route",
            "del",
            "10.240.1.5/32",
            "dev",
            "lo",
            "proto",
            "67",
            "metric",
            "8000",
        ]);
        let guest6 = "fd42:7::5".parse().unwrap();
        let source = "::1".parse().unwrap();
        for installed in [false, true] {
            let result = super::super::guest::Network::install_return(device, guest6, Some(source), &config, |args| {
                if installed {
                    ip(&args.iter().map(String::as_str).collect::<Vec<_>>());
                }
                Err(Error::Host(HostError::GuestOwnedNetworkCommandTimeout))
            });
            assert!(matches!(
                result,
                Err(Error::Host(HostError::GuestOwnedNetworkCommandTimeout))
            ));
            assert!(ip(&["-6", "route", "show", "exact", "fd42:7::5/128"]).is_empty());
            assert!(config.guest_routes.snapshot(deadline()).unwrap().1.is_empty());
        }
        // 同一目的、设备、协议和 metric 也不能代替首选源校验。
        let other = Config::defaults().unwrap();
        let conflict = super::super::guest::Network::install_return(device, guest, None, &other, |args| {
            let mut changed = args.iter().map(String::as_str).collect::<Vec<_>>();
            changed.extend(["src", "127.0.0.1"]);
            ip(&changed);
            Err(Error::Host(HostError::GuestOwnedNetworkCommandTimeout))
        });
        assert!(matches!(conflict, Err(Error::Host(HostError::RouteConflict))));
        assert!(!ip(&["route", "show", "exact", "10.240.1.5/32"]).is_empty());
        assert!(!other.guest_routes.current(1, deadline()).unwrap());
        ip(&[
            "route",
            "del",
            "10.240.1.5/32",
            "dev",
            "lo",
            "proto",
            "67",
            "metric",
            "1",
            "src",
            "127.0.0.1",
        ]);
        let sources = BTreeSet::from([CidrPrefix::new("10.7.0.0".parse().unwrap(), 16).unwrap()]);
        let imports = BTreeSet::from([CidrPrefix::new("10.99.0.0".parse().unwrap(), 16).unwrap()]);

        ip(&["-4", "rule", "add", "pref", "10000", "table", "main"]);
        let (mut resource, file) =
            Resource::create(config, bee_core::packetizer::DEFAULT_INNER_MTU, deadline()).unwrap();
        assert_eq!(
            failure(resource.sync_peering_rules(&sources, &imports, deadline())),
            "PolicyRuleConflict"
        );
        ip(&["-4", "rule", "del", "pref", "10000", "table", "main"]);

        ip(&["link", "set", "dev", "bee0", "up"]);
        ip(&["link", "add", "dummy0", "type", "dummy"]);
        ip(&["addr", "add", "10.7.0.2/32", "dev", "dummy0"]);
        ip(&["link", "set", "dev", "dummy0", "up"]);
        ip(&["route", "add", "10.99.0.2/32", "dev", "dummy0"]);
        ip(&["route", "add", "10.99.0.0/16", "dev", "bee0", "table", "100"]);
        ip(&["route", "add", "default", "dev", "dummy0"]);

        resource.sync_peering_rules(&sources, &imports, deadline()).unwrap();
        assert_eq!(resource.owned_policy_rules.len(), 3);
        let rules: Value = serde_json::from_slice(&ip(&["-j", "-4", "rule", "show"])).unwrap();
        let snapshot = resource.rule_snapshot("-4", deadline()).unwrap();
        assert_eq!(
            policy_rules_present(
                resource.config.peering_routing.unwrap(),
                &resource.owned_policy_rules,
                "-4",
                &snapshot
            )
            .unwrap(),
            resource.owned_policy_rules
        );
        let entries = rules.as_array().unwrap();
        let has = |priority: u64, key: &str, value: &str| {
            entries.iter().any(|entry| {
                entry["priority"].as_u64() == Some(priority)
                    && entry["protocol"].as_str() == Some("66")
                    && entry["table"].as_str() == Some("100")
                    && entry[key].as_str() == Some(value)
            })
        };
        assert!(has(10000, "src", "10.7.0.0"), "{rules}");
        assert!(
            entries.iter().any(|entry| {
                entry["priority"] == 10256
                    && entry["protocol"] == "66"
                    && entry["table"] == "main"
                    && entry["dst"] == "10.99.0.0"
                    && entry["suppress_prefixlen"] == 0
            }),
            "main preference rule must suppress the default route: {rules}"
        );
        assert!(
            entries.iter().any(|entry| {
                entry["priority"] == 10257
                    && entry["protocol"] == "66"
                    && entry["table"] == "100"
                    && entry["dst"] == "10.99.0.0"
            }),
            "{rules}"
        );
        // Use a bound local A source to exercise both the source rule and the fallback table.
        assert!(
            String::from_utf8(ip(&["route", "get", "10.99.9.9"]))
                .unwrap()
                .contains("dev bee0"),
            "fallback peering table must be used when main has no route"
        );
        assert!(
            String::from_utf8(ip(&["route", "get", "10.99.2.2"]))
                .unwrap()
                .contains("dev bee0"),
            "fallback peering table must be reached after main misses"
        );
        assert!(
            String::from_utf8(ip(&["route", "get", "10.99.0.2"]))
                .unwrap()
                .contains("dev dummy0"),
            "main member route must precede the peering fallback"
        );
        assert!(
            String::from_utf8(ip(&["route", "get", "10.98.9.9"]))
                .unwrap()
                .contains("dev dummy0"),
            "destinations outside imported prefixes still use the main default route"
        );
        assert!(
            String::from_utf8(ip(&["route", "get", "10.99.0.2", "from", "10.7.0.2"]))
                .unwrap()
                .contains("dev bee0"),
            "A source rule must select the private peering table"
        );
        resource
            .sync_peering_rules(&BTreeSet::new(), &BTreeSet::new(), deadline())
            .unwrap();
        let rules: Value = serde_json::from_slice(&ip(&["-j", "-4", "rule", "show"])).unwrap();
        assert!(
            !rules
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["protocol"].as_str() == Some("66")),
            "policy rules must be removed with the mapping: {rules}"
        );
        drop(file);
        drop(resource);
    }

    #[test]
    #[ignore = "requires root and a fresh unshare --net namespace with /dev/net/tun"]
    fn peering_policy_routes_materialize_validate_and_fence() {
        use crate::routes::{Desired, Routes};
        let parent = std::env::var("BEE_TEST_PARENT_NETNS").unwrap();
        assert_ne!(
            parent,
            std::fs::read_link("/proc/self/ns/net").unwrap().to_str().unwrap()
        );
        let config = Config::parse(
            b"tun_name = 'bee0'\nallowed_prefixes = ['10.7.0.0/16', '10.99.0.0/16']\n\
              [peering_routing]\ntable = 100\nsource_priority = 10000\nfallback_priority = 10256\n",
        )
        .unwrap();
        let (resource, file) = Resource::create(
            config,
            bee_core::packetizer::DEFAULT_INNER_MTU,
            Instant::now() + super::super::TIMEOUT,
        )
        .unwrap();
        let mut routes = Routes::host(resource);
        let desired = Desired {
            version: 1,
            addresses: BTreeSet::from(["10.99.0.2".parse().unwrap()]),
            routes: prefixes(&["10.99.0.1/32"]),
            peering_routes: prefixes(&["10.7.0.0/16"]),
            peering_sources: prefixes(&["10.99.0.0/16"]),
            masquerade: BTreeSet::new(),
            forward: false,
        };
        let endpoints = BTreeSet::new();
        let deadline = || Instant::now() + super::super::TIMEOUT;
        routes.apply_host(&desired, &endpoints, deadline()).unwrap();
        // 再次验证同一版本时，实际内核规则必须能匹配已归属集合。
        routes.apply_host(&desired, &endpoints, deadline()).unwrap();
        let check = routes.host_check(&endpoints).unwrap();
        assert!(check.run(deadline()).unwrap());
        let rules: Value = serde_json::from_slice(
            &Command::new(ip_path())
                .env_clear()
                .args(["-j", "-4", "rule", "show"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap();
        assert!(
            rules
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| { entry["priority"] == 10000 && entry["table"] == "100" && entry["protocol"] == "66" }),
            "{rules}"
        );
        assert!(
            rules.as_array().unwrap().iter().any(|entry| {
                entry["priority"] == 10256
                    && entry["table"] == "main"
                    && entry["protocol"] == "66"
                    && entry["suppress_prefixlen"] == 0
            }),
            "{rules}"
        );
        assert!(
            rules
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| { entry["priority"] == 10257 && entry["table"] == "100" && entry["protocol"] == "66" }),
            "{rules}"
        );
        routes.fence_host(deadline()).unwrap();
        let check = routes.host_check(&endpoints).unwrap();
        assert!(check.run(deadline()).unwrap());
        drop(file);
        routes.close_host().unwrap();
    }

    #[test]
    #[ignore = "requires root and a fresh unshare --net namespace with /dev/net/tun"]
    fn gateway_installs_and_removes_the_nat_table() {
        let parent = std::env::var("BEE_TEST_PARENT_NETNS").unwrap();
        assert_ne!(
            parent,
            std::fs::read_link("/proc/self/ns/net").unwrap().to_string_lossy()
        );
        let deadline = || Instant::now() + super::super::TIMEOUT;
        let (resource, _file) =
            Resource::create(config(COEXIST), bee_core::packetizer::DEFAULT_INNER_MTU, deadline()).unwrap();
        let table_exists = || {
            std::process::Command::new(nft_path())
                .args(["list", "table", nat::FAMILY, nat::TABLE])
                .output()
                .unwrap()
                .status
                .success()
        };
        assert!(!table_exists(), "the namespace starts without a bee_nat table");

        let mut masquerade = BTreeSet::new();
        masquerade.insert(CidrPrefix::new("10.8.0.0".parse().unwrap(), 16).unwrap());
        resource.sync_gateway(true, &masquerade, deadline()).unwrap();
        assert!(table_exists(), "a gateway version must install the nat table");
        let listing = String::from_utf8(
            std::process::Command::new(nft_path())
                .args(["list", "table", nat::FAMILY, nat::TABLE])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap();
        assert!(
            listing.contains("masquerade"),
            "the installed table must carry the masquerade rule:\n{listing}"
        );
        assert!(
            listing.contains("type nat hook postrouting"),
            "masquerade is only valid in a nat chain:\n{listing}"
        );

        // 撤掉网关：表必须真的消失，否则停止后规则还在改写宿主流量。
        resource.sync_gateway(false, &BTreeSet::new(), deadline()).unwrap();
        assert!(!table_exists(), "withdrawing the gateway must delete the table");
    }

    const PEERING_ROUTING: &str = "\
[peering_routing]
table = 100
source_priority = 10000
fallback_priority = 10256";

    #[test]
    fn peering_rules_have_exact_argv_and_ownership_markers() {
        use serde_json::json;
        let config = config(PEERING_ROUTING);
        let routing = config.peering_routing.unwrap();
        let sources = prefixes(&["10.97.0.0/16"]);
        let imports = prefixes(&["10.99.0.0/16"]);
        let desired = peering_rules(routing, &sources, &imports);
        let source = desired
            .iter()
            .find(|rule| matches!(rule.selector, PeeringSelector::Source(_)))
            .copied()
            .unwrap();
        let preference = desired
            .iter()
            .find(|rule| matches!(rule.selector, PeeringSelector::Destination(_)) && rule.suppress_prefixlen.is_some())
            .copied()
            .unwrap();
        let fallback = desired
            .iter()
            .find(|rule| matches!(rule.selector, PeeringSelector::Destination(_)) && rule.suppress_prefixlen.is_none())
            .copied()
            .unwrap();
        assert_eq!(
            source.args("add"),
            words(&[
                "-4",
                "rule",
                "add",
                "pref",
                "10000",
                "from",
                "10.97.0.0/16",
                "lookup",
                "100",
                "protocol",
                "66",
            ])
        );
        assert_eq!(
            preference.args("del"),
            words(&[
                "-4",
                "rule",
                "del",
                "pref",
                "10256",
                "to",
                "10.99.0.0/16",
                "lookup",
                "main",
                "suppress_prefixlength",
                "0",
                "protocol",
                "66",
            ])
        );
        assert_eq!(
            fallback.args("del"),
            words(&[
                "-4",
                "rule",
                "del",
                "pref",
                "10257",
                "to",
                "10.99.0.0/16",
                "lookup",
                "100",
                "protocol",
                "66",
            ])
        );
        assert!(check_peering_rule_args(&config, &source.args("add")).is_ok());
        assert!(check_peering_rule_args(&config, &preference.args("del")).is_ok());
        assert!(check_peering_rule_args(&config, &fallback.args("del")).is_ok());
        let mut wrong = source.args("add");
        wrong[8] = "101".to_owned();
        assert_eq!(failure(check_peering_rule_args(&config, &wrong)), "CommandRefused");
        let mut wrong_suppress = preference.args("add");
        wrong_suppress[10] = "1".to_owned();
        assert_eq!(
            failure(check_peering_rule_args(&config, &wrong_suppress)),
            "CommandRefused"
        );
        let snapshot = json!([
            {"priority": 0, "src": "all", "table": "local"},
            {"priority": 10000, "src": "10.97.0.0", "srclen": 16, "table": "100", "protocol": "66"},
            {"priority": 10256, "src": "all", "dst": "10.99.0.0", "dstlen": 16, "table": "main", "suppress_prefixlen": 0, "protocol": "66"},
            {"priority": 10257, "src": "all", "dst": "10.99.0.0", "dstlen": 16, "table": "100", "protocol": "66"},
            {"priority": 5200, "src": "all", "fwmark": "0x80000", "fwmask": "0xff0000", "action": "prohibit"}
        ]);
        assert_eq!(
            policy_rules_present(routing, &desired, "-4", &rule_snapshot(&snapshot)).unwrap(),
            desired
        );
        // 同优先级的未知规则不能被当作本实例的规则。
        let mut wrong = snapshot.clone();
        wrong[1]["protocol"] = json!("65");
        assert_eq!(
            failure(policy_rules_present(
                routing,
                &BTreeSet::new(),
                "-4",
                &rule_snapshot(&wrong)
            )),
            "PolicyTableConflict"
        );
        let mut priority = snapshot.clone();
        priority[1] = json!({
            "priority": 10000, "src": "all", "table": "main"
        });
        assert_eq!(
            failure(policy_rules_present(
                routing,
                &BTreeSet::new(),
                "-4",
                &rule_snapshot(&priority)
            )),
            "PolicyRuleConflict"
        );
        let mut wrong_preference = snapshot.clone();
        wrong_preference[2]["protocol"] = json!("65");
        assert_eq!(
            failure(policy_rules_present(
                routing,
                &desired,
                "-4",
                &rule_snapshot(&wrong_preference)
            )),
            "PolicyRuleConflict"
        );
        // 任何优先级引用本实例私有表的外部规则都要拒绝。
        let mut occupied = snapshot.clone();
        occupied.as_array_mut().unwrap().push(json!({
            "priority": 11000, "src": "all", "table": "100"
        }));
        assert_eq!(
            failure(policy_rules_present(routing, &desired, "-4", &rule_snapshot(&occupied))),
            "PolicyTableConflict"
        );
        let mut malformed = snapshot.clone();
        malformed[1]["srclen"] = json!("x");
        assert_eq!(
            failure(policy_rules_present(
                routing,
                &desired,
                "-4",
                &rule_snapshot(&malformed)
            )),
            "SnapshotMalformed"
        );
    }

    #[test]
    fn peering_route_args_require_the_configured_table_and_planned_prefix() {
        let peering_config = config(PEERING_ROUTING);
        let mut view = accepted(&[], &[], &[]);
        view.peering_routes = prefixes(&["10.99.0.0/16"]);
        let planned = words(&[
            "-4",
            "route",
            "add",
            "10.99.0.0/16",
            "dev",
            "bee0",
            "table",
            "100",
            "protocol",
            "66",
        ]);
        assert!(check_args(&peering_config, &planned, Some(&view)).is_ok());
        assert!(installs(&planned));
        let withdrawn = words(&[
            "-4",
            "route",
            "del",
            "10.99.0.0/16",
            "dev",
            "bee0",
            "table",
            "100",
            "protocol",
            "66",
        ]);
        assert!(check_args(&peering_config, &withdrawn, Some(&view)).is_ok());
        assert!(!installs(&withdrawn));
        let unplanned = words(&[
            "-4",
            "route",
            "add",
            "10.98.0.0/16",
            "dev",
            "bee0",
            "table",
            "100",
            "protocol",
            "66",
        ]);
        assert_eq!(
            failure(check_args(&peering_config, &unplanned, Some(&view))),
            "RouteUnplanned"
        );
        let wrong_table = words(&[
            "-4",
            "route",
            "add",
            "10.99.0.0/16",
            "dev",
            "bee0",
            "table",
            "101",
            "protocol",
            "66",
        ]);
        assert_eq!(
            failure(check_args(&peering_config, &wrong_table, Some(&view))),
            "CommandRefused"
        );
        let wrong_protocol = words(&[
            "-4",
            "route",
            "add",
            "10.99.0.0/16",
            "dev",
            "bee0",
            "table",
            "100",
            "protocol",
            "65",
        ]);
        assert_eq!(
            failure(check_args(&peering_config, &wrong_protocol, Some(&view))),
            "CommandRefused"
        );
        assert_eq!(failure(check_args(&peering_config, &planned, None)), "ViewNotValidated");
        assert_eq!(
            failure(check_args(&peering_config, &wrong_table, Some(&view))),
            "CommandRefused"
        );
        assert_eq!(failure(check_args(&peering_config, &planned, None)), "ViewNotValidated");
        let no_policy = config("");
        assert_eq!(failure(check_args(&no_policy, &planned, Some(&view))), "CommandRefused");
    }

    #[test]
    fn private_table_conflicts_allow_foreign_overlap_but_guard_endpoints_and_table() {
        let observation = Observation {
            local: BTreeSet::from(["10.97.0.2".parse().unwrap()]),
            routes: vec![("10.97.0.1".parse().unwrap(), 32u8)],
            tables: BTreeSet::from([254]),
        };
        let own = BTreeSet::from(["10.99.0.2".parse().unwrap()]);
        let routes = prefixes(&["10.97.0.0/16"]);
        let empty = BTreeSet::new();
        assert!(
            conflicts_peering(&observation, &own, &routes, &empty, Some(100)).is_ok(),
            "private table may overlap another interface's address and routes"
        );
        assert_eq!(
            failure(conflicts_peering(
                &observation,
                &BTreeSet::from(["10.97.0.2".parse().unwrap()]),
                &routes,
                &empty,
                Some(100)
            )),
            "LocalConflict"
        );
        assert_eq!(
            failure(conflicts_peering(
                &observation,
                &own,
                &routes,
                &BTreeSet::from(["10.97.0.9".parse().unwrap()]),
                Some(100)
            )),
            "EndpointConflict"
        );
        let occupied = Observation {
            tables: BTreeSet::from([100]),
            ..observation
        };
        assert_eq!(
            failure(conflicts_peering(&occupied, &own, &routes, &empty, Some(100))),
            "PolicyTableConflict"
        );
        assert_eq!(
            failure(conflicts_peering(
                &Observation {
                    local: BTreeSet::new(),
                    routes: vec![],
                    tables: BTreeSet::new(),
                },
                &own,
                &routes,
                &empty,
                None
            )),
            "PolicyRoutingUnconfigured"
        );
        assert!(conflicts_peering(&occupied, &own, &BTreeSet::new(), &empty, None).is_ok());
        assert_eq!(
            failure(conflicts_peering(&occupied, &own, &BTreeSet::new(), &empty, Some(100))),
            "PolicyTableConflict"
        );
    }

    #[test]
    fn snapshot_contains_verifies_private_table_routes() {
        let mut snapshot = Snapshot {
            links: vec![link_snapshot(4, "bee0", &[])],
            v4: vec![
                RouteInfo {
                    table: 100,
                    protocol: 66,
                    ..route_info("10.99.0.0/16", Some(4))
                },
                route_info("10.97.0.0/16", Some(4)),
            ],
            v6: vec![],
        };
        let empty_addresses = BTreeSet::<IpAddr>::new();
        let main_routes = prefixes(&["10.97.0.0/16"]);
        let peering = prefixes(&["10.99.0.0/16"]);
        assert!(
            snapshot
                .contains(4, "bee0", &empty_addresses, &main_routes, &peering, Some(100))
                .unwrap()
        );
        assert!(
            !snapshot
                .contains(4, "bee0", &empty_addresses, &main_routes, &peering, Some(101))
                .unwrap()
        );
        snapshot.v4[0].protocol = 0;
        assert!(
            !snapshot
                .contains(4, "bee0", &empty_addresses, &main_routes, &peering, Some(100))
                .unwrap(),
            "a private-table route without the Bee protocol marker must not be adopted"
        );
        snapshot.v4[0].protocol = 66;
        assert!(
            !snapshot
                .contains(
                    4,
                    "bee0",
                    &empty_addresses,
                    &main_routes,
                    &prefixes(&["10.97.0.0/16"]),
                    Some(100)
                )
                .unwrap()
        );
        snapshot.v4[0].has_gateway = true;
        assert!(
            !snapshot
                .contains(4, "bee0", &empty_addresses, &main_routes, &peering, Some(100))
                .unwrap()
        );
    }
}
