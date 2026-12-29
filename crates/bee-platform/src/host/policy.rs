//! 本地管理员配置的宿主 TUN 策略。
use super::guard::{MAX_ENDPOINTS, contains_endpoint};
use crate::routes::VIEW_CAPACITY;
use bee_core::{Error, HostError, Result, routing::CidrPrefix};
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fs::{File, OpenOptions},
    io::Read,
    net::{IpAddr, Ipv4Addr},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
};

/// `IFNAMSIZ` minus the NUL, the same bound the kernel interface name has.
const NAME_MAX: usize = 15;
/// Unchanged from the existing protected member configuration.
const MAX_BYTES: usize = 64 * 1024;
pub const MAX_COEXIST: usize = 8;
/// 每个宿主实例最多生成多少条 peering 策略规则。
pub const MAX_PEERING_RULES: usize = 256;
pub const DEFAULT_PEERING_SOURCE_PRIORITY: u32 = 10000;
/// 每实例预留 `MAX_PEERING_RULES` 个源优先级，因此默认目的规则从 10000 + 256 开始。
pub const DEFAULT_PEERING_FALLBACK_PRIORITY: u32 = 10256;
/// `ip rule` 中 `main`、`default` 固定优先级之间的边界。
const MAIN_RULE_PRIORITY: u32 = 32766;
/// 策略路由规则自带的标记协议号；删除前用它和完整选择器共同确认归属。
pub const PEERING_RULE_PROTOCOL: u16 = 66;

const ROOT_UID: u32 = 0;
/// Directories may not be writable by group or other users.
const SHARED_WRITE: u32 = 0o022;
pub const DEFAULT_TUN_NAME: &str = "bee";
pub const DEFAULT_PREFIXES: [&str; 2] = ["172.29.0.0/16", "fd42:6::/64"];
pub const DEFAULT_CONFIG_PATH: &str = "/etc/bee/host.toml";
const REMOVED_FIELDS: [&str; 3] = ["member_config", "runtime_uid", "runtime_gid"];

/// 路径的字节拼写校验：符号链接、重解析与父目录权限分别由 `HostError::HostConfig*` 报告，
/// 而“这个字符串本身不是一条可接受的规范绝对路径”没有对应的领域变体。
const HOST_CONFIG_PATH: &str = "HOST_CONFIG_PATH";
/// 文档规模上限：超限说明配置文档本身不合格，不是运行时容量耗尽。
const HOST_CONFIG_SIZE: &str = "HOST_CONFIG_SIZE";
const HOST_CONFIG_JSON: &str = "HOST_CONFIG_JSON";
/// 配置字段的取值校验与运行时的 `HostError::TunName` 同名但不同事：这里拒绝的是文档里的名字。
const HOST_TUN_NAME: &str = "HOST_TUN_NAME";
const HOST_PREFIX_COUNT: &str = "HOST_PREFIX_COUNT";
const HOST_PREFIX_FORMAT: &str = "HOST_PREFIX_FORMAT";
const HOST_PREFIX_HOST_BITS: &str = "HOST_PREFIX_HOST_BITS";
const HOST_PREFIX_SCOPE: &str = "HOST_PREFIX_SCOPE";
const HOST_PREFIX_OVERLAP: &str = "HOST_PREFIX_OVERLAP";
const HOST_VIEW_OVERLAP: &str = "HOST_VIEW_OVERLAP";
const HOST_VIEW_OUTSIDE: &str = "HOST_VIEW_OUTSIDE";
const HOST_PEERING_TABLE: &str = "HOST_PEERING_TABLE";
const HOST_PEERING_PRIORITY: &str = "HOST_PEERING_PRIORITY";
/// 可执行文件路径的可接受形状，与文档路径同一规则。
const HOST_EXECUTABLE_PATH: &str = "HOST_EXECUTABLE_PATH";

/// One parsed, administrator-approved private prefix from `allowed_prefixes`.
///
/// The address is stored with its host bits already cleared, so `contains` is a plain mask
/// comparison and no caller can widen the administrator's choice by reusing this type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prefix {
    pub address: IpAddr,
    pub length: u8,
}

impl std::fmt::Display for Prefix {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}/{}", self.address, self.length)
    }
}

impl Prefix {
    /// Parse the address and length semantically. Any spelling accepted by the standard IP parser
    /// is equal to every other spelling of the same address, so uppercase, expanded IPv6 and a
    /// zero-padded prefix length are not separate policy decisions. Host bits, the prefix range
    /// and the private scope are still checked on the parsed values.
    fn parse(value: &str) -> Result<Self> {
        let (text, length) = value.split_once('/').ok_or(Error::Invalid(HOST_PREFIX_FORMAT))?;
        let length: u8 = length.parse().map_err(|_| Error::Invalid(HOST_PREFIX_FORMAT))?;
        let domain: IpAddr = text.parse().map_err(|_| Error::Invalid(HOST_PREFIX_FORMAT))?;
        let (address, maximum): (IpAddr, u8) = match domain {
            IpAddr::V4(address) => (IpAddr::V4(address), 32),
            IpAddr::V6(address) => (IpAddr::V6(address), 128),
        };
        // Zero is the default route and nothing else, so it is a format error here, not a scope.
        if !(1..=maximum).contains(&length) {
            return Err(Error::Invalid(HOST_PREFIX_FORMAT));
        }
        if bee_core::prefix::Prefix::new(address, length).is_none() {
            return Err(Error::Invalid(HOST_PREFIX_HOST_BITS));
        }
        let private = match address {
            IpAddr::V4(address) => private_v4(address, length),
            IpAddr::V6(address) => length >= 7 && address.octets()[0] & 0xfe == 0xfc,
        };
        if !private {
            return Err(Error::Invalid(HOST_PREFIX_SCOPE));
        }
        Ok(Self { address, length })
    }

    fn contains(&self, address: IpAddr) -> bool {
        bee_core::prefix::Prefix::new(self.address, self.length).is_some_and(|prefix| prefix.contains(address))
    }

    /// Two parsed prefixes overlap exactly when one contains the other.
    fn overlaps(&self, other: &Self) -> bool {
        match (
            bee_core::prefix::Prefix::new(self.address, self.length),
            bee_core::prefix::Prefix::new(other.address, other.length),
        ) {
            (Some(left), Some(right)) => left.overlaps(&right),
            _ => false,
        }
    }
}

/// RFC1918 membership. A longer prefix inside the block is accepted, a shorter one is not: the
/// administrator may hand out a part of a private range, never a supernet that crosses out of it.
fn private_v4(address: Ipv4Addr, length: u8) -> bool {
    let octets = address.octets();
    (length >= 8 && octets[0] == 10)
        || (length >= 12 && octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (length >= 16 && octets[0] == 192 && octets[1] == 168)
}

/// One fwmark selector, applied separately to each allowed destination prefix.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Coexist {
    #[serde(deserialize_with = "deserialize_mark")]
    pub fwmark: u32,
    #[serde(deserialize_with = "deserialize_mark")]
    pub mask: u32,
    pub priority: u32,
}

/// Mark text is ASCII decimal or 0x-prefixed hexadecimal, without signs or separators.
pub fn parse_mark(text: &str) -> Option<u32> {
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        if hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return u32::from_str_radix(hex, 16).ok();
        }
    } else if text.bytes().all(|byte| byte.is_ascii_digit()) {
        return text.parse().ok();
    }
    None
}

fn deserialize_mark<'de, D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<u32, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Mark {
        Integer(u32),
        Text(String),
    }
    match Mark::deserialize(deserializer)? {
        Mark::Integer(value) => Ok(value),
        Mark::Text(text) => {
            parse_mark(&text).ok_or_else(|| serde::de::Error::custom("expected an unsigned 32-bit mark"))
        }
    }
}

pub fn check_coexist(entries: &[Coexist]) -> Result<()> {
    if entries.len() > MAX_COEXIST {
        return Err(Error::Invalid("HOST_COEXIST_COUNT"));
    }
    let mut priorities = BTreeSet::new();
    for entry in entries {
        if entry.mask == 0 || entry.fwmark & !entry.mask != 0 {
            return Err(Error::Invalid("HOST_COEXIST_MARK"));
        }
        if !(1..=32765).contains(&entry.priority) || !priorities.insert(entry.priority) {
            return Err(Error::Invalid("HOST_COEXIST_PRIORITY"));
        }
    }
    Ok(())
}

pub fn check_peering_routing(routing: PeeringRouting, coexist: &[Coexist]) -> Result<()> {
    if !(1..=252).contains(&routing.table) {
        return Err(Error::Invalid(HOST_PEERING_TABLE));
    }
    let source_end = routing
        .source_priority
        .checked_add(MAX_PEERING_RULES as u32)
        .ok_or(Error::Invalid(HOST_PEERING_PRIORITY))?;
    let fallback_end = routing
        .fallback_priority
        .checked_add(MAX_PEERING_RULES as u32)
        .ok_or(Error::Invalid(HOST_PEERING_PRIORITY))?;
    if !(1..MAIN_RULE_PRIORITY).contains(&routing.source_priority)
        || routing.fallback_priority < source_end
        || fallback_end > MAIN_RULE_PRIORITY
    {
        return Err(Error::Invalid(HOST_PEERING_PRIORITY));
    }
    if coexist.iter().any(|entry| {
        (routing.source_priority..source_end).contains(&entry.priority)
            || (routing.fallback_priority..fallback_end).contains(&entry.priority)
    }) {
        return Err(Error::Invalid(HOST_PEERING_PRIORITY));
    }
    Ok(())
}

/// 每个实例的私有 peering 路由表、源规则带和目的规则带的起始优先级。
/// 目的规则带为每个导入前缀生成一对规则：先查主表并抑制默认路由，再查私有表。
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PeeringRouting {
    pub table: u32,
    pub source_priority: u32,
    pub fallback_priority: u32,
}

/// The administrator document. Unknown or repeated fields are refused, including within the
/// optional coexistence entries.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    tun_name: String,
    allowed_prefixes: Vec<String>,
    #[serde(default)]
    coexist: Vec<Coexist>,
    #[serde(default)]
    peering_routing: Option<PeeringRouting>,
    /// 缺省时自动协商；显式值只接受 TOML 布尔值。
    #[serde(default, deserialize_with = "deserialize_gso")]
    tun_gso: Option<bool>,
}

fn deserialize_gso<'de, D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Option<bool>, D::Error> {
    bool::deserialize(deserializer).map(Some)
}

/// One parsed `HOST_CONFIG`.
#[derive(Clone)]
pub struct Config {
    pub tun_name: String,
    pub allowed_prefixes: Vec<Prefix>,
    explicit_prefixes: bool,
    pub(super) guest_routes: super::guest::GatewayRoutes,
    pub coexist: Vec<Coexist>,
    pub peering_routing: Option<PeeringRouting>,
    /// 缺省为自动协商，显式值指定是否强制启用。
    pub tun_gso: Option<bool>,
}

impl Config {
    /// 路由功能可能允许转发授权网段之外的 IPv6，需保留 IPv6 的最小 MTU。
    pub fn supports_ipv6(&self, routing_enabled: bool) -> bool {
        routing_enabled || self.allowed_prefixes.iter().any(|prefix| prefix.address.is_ipv6())
    }

    pub fn peering_table(&self) -> Option<u32> {
        self.peering_routing.as_ref().map(|routing| routing.table)
    }

    /// 该路由前缀是否在管理员授予的私有前缀范围内；默认路由不在授权范围内。
    pub fn allows_route(&self, route: CidrPrefix) -> bool {
        !route.is_default()
            && self
                .allowed_prefixes
                .iter()
                .any(|allowed| allowed.contains(route.addr()) && allowed.length <= route.prefix_len())
    }

    /// 内建地址范围不授予整段引流权限。相邻授权仅在完整覆盖父段时折叠。
    pub(crate) fn pool_grants(&self) -> BTreeSet<CidrPrefix> {
        if !self.explicit_prefixes {
            return BTreeSet::new();
        }
        aggregate(
            self.allowed_prefixes
                .iter()
                .filter_map(|p| CidrPrefix::new(p.address, p.length).ok())
                .collect(),
        )
    }

    /// 核对策略路由规则的容量、优先区间和源/导入前缀授权。
    pub fn check_peering(&self, sources: &BTreeSet<CidrPrefix>, imports: &BTreeSet<CidrPrefix>) -> Result<()> {
        if sources.is_empty() && imports.is_empty() {
            return Ok(());
        }
        let Some(routing) = self.peering_routing else {
            return Err(Error::Host(HostError::PolicyRoutingUnconfigured));
        };
        let destination_rules = imports
            .len()
            .checked_mul(2)
            .ok_or(Error::Host(HostError::PolicyRuleLimit))?;
        if sources
            .len()
            .checked_add(destination_rules)
            .is_none_or(|count| count > MAX_PEERING_RULES)
        {
            return Err(Error::Host(HostError::PolicyRuleLimit));
        }
        let source_end = routing
            .source_priority
            .checked_add(sources.len() as u32)
            .ok_or(Error::Invalid(HOST_PEERING_PRIORITY))?;
        let fallback_end = routing
            .fallback_priority
            .checked_add(destination_rules as u32)
            .ok_or(Error::Invalid(HOST_PEERING_PRIORITY))?;
        if source_end > routing.fallback_priority || fallback_end > MAIN_RULE_PRIORITY {
            return Err(Error::Invalid(HOST_PEERING_PRIORITY));
        }
        if self.coexist.iter().any(|entry| {
            (routing.source_priority..source_end).contains(&entry.priority)
                || (routing.fallback_priority..fallback_end).contains(&entry.priority)
        }) {
            return Err(Error::Invalid(HOST_PEERING_PRIORITY));
        }
        for prefix in sources {
            let inside = self
                .allowed_prefixes
                .iter()
                .any(|allowed| allowed.contains(prefix.addr()) && allowed.length <= prefix.prefix_len());
            if !inside {
                return Err(Error::Invalid(HOST_VIEW_OUTSIDE));
            }
        }
        for prefix in imports {
            if !self.allows_route(*prefix) {
                return Err(Error::Invalid(HOST_VIEW_OUTSIDE));
            }
        }
        Ok(())
    }

    pub fn defaults() -> Result<Self> {
        Ok(Self {
            tun_name: DEFAULT_TUN_NAME.to_owned(),
            explicit_prefixes: false,
            guest_routes: Default::default(),
            allowed_prefixes: DEFAULT_PREFIXES.into_iter().map(Prefix::parse).collect::<Result<_>>()?,
            coexist: Vec::new(),
            peering_routing: None,
            tun_gso: None,
        })
    }

    /// 不跟随路径中的符号链接；只接受 root 拥有且不能被其他用户改写的文件。
    pub fn load(path: &Path) -> Result<Self> {
        if !path.is_absolute() {
            return Err(Error::Invalid(HOST_CONFIG_PATH));
        }
        Self::parse(&read(open_config(path)?)?)
    }

    pub fn verify_output_parent(path: &Path) -> Result<()> {
        pin_parent(path, HOST_CONFIG_PATH).map(|_| ())
    }

    /// 在读取成员身份或创建状态之前检查宿主策略，包括已移除的旧键。
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(Error::Invalid(HOST_CONFIG_SIZE));
        }
        let document = bee_local_config::toml_config::document(bytes).map_err(|_| Error::Invalid(HOST_CONFIG_JSON))?;
        let removed: Vec<_> = REMOVED_FIELDS
            .into_iter()
            .filter(|field| document.get(field).is_some())
            .collect();
        if !removed.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("HOST_CONFIG_REMOVED_FIELDS: {}", removed.join(", ")),
            )
            .into());
        }
        let raw: Raw =
            bee_local_config::toml_config::deserialize(bytes).map_err(|_| Error::Invalid(HOST_CONFIG_JSON))?;
        check_coexist(&raw.coexist)?;
        if let Some(routing) = raw.peering_routing {
            check_peering_routing(routing, &raw.coexist)?;
        }
        Ok(Self {
            tun_name: tun_name(&raw.tun_name)?,
            explicit_prefixes: true,
            guest_routes: Default::default(),
            allowed_prefixes: prefixes(&raw.allowed_prefixes)?,
            coexist: raw.coexist,
            peering_routing: raw.peering_routing,
            tun_gso: raw.tun_gso,
        })
    }

    /// Trust boundary for the address half of one view: the parent checks the whole set before
    /// touching the kernel, and never installs an address that is also a route or a real underlay
    /// endpoint. The gateway half is checked separately by [`Self::check_gateway`].
    pub fn check_addresses(
        &self,
        addresses: &BTreeSet<IpAddr>,
        routes: &BTreeSet<CidrPrefix>,
        endpoints: &BTreeSet<IpAddr>,
    ) -> Result<()> {
        self.check_limits(addresses, routes, endpoints)?;
        for address in addresses {
            if !self.allowed_prefixes.iter().any(|prefix| prefix.contains(*address)) {
                return Err(Error::Invalid(HOST_VIEW_OUTSIDE));
            }
            // An address equal to the transport endpoint would steer the member's own
            // underlying traffic into the TUN.
            if endpoints.contains(address) {
                return Err(Error::Host(HostError::EndpointConflict));
            }
            // 本机地址同时被一条路由覆盖，会让它既本地又远端。
            if routes.iter().any(|route| route.contains(*address)) {
                return Err(Error::Invalid(HOST_VIEW_OVERLAP));
            }
        }
        Ok(())
    }

    pub fn check_guest_addresses(&self, addresses: impl Iterator<Item = IpAddr>) -> Result<()> {
        for address in addresses {
            // 固定的叶节点地址段独立于普通成员范围；其他治理地址须处于宿主允许的网段内。
            let leaf = match address {
                IpAddr::V4(ip) => ip.octets()[0] == 10 && ip.octets()[1] >= 240,
                IpAddr::V6(ip) => ip.segments()[..4] == [0xfd42, 7, 0, 0],
            };
            if !leaf && !self.allowed_prefixes.iter().any(|prefix| prefix.contains(address)) {
                return Err(Error::Invalid("HOST_GUEST_ADDRESS_OUTSIDE"));
            }
        }
        Ok(())
    }

    /// The gateway half: prefixes, the masqueraded subset and whether forwarding is asked for.
    ///
    /// A transit prefix learned from an advertisement is outside the administrator's private
    /// grant by nature, so it is admitted only when this node actually acts as a gateway. Every
    /// other prefix must stay inside `allowed_prefixes`, exactly as before.
    pub fn check_gateway(
        &self,
        routes: &BTreeSet<CidrPrefix>,
        masquerade: &BTreeSet<CidrPrefix>,
        forward: bool,
        endpoints: &BTreeSet<IpAddr>,
    ) -> Result<()> {
        if routes.len() > VIEW_CAPACITY {
            return Err(Error::Host(HostError::RouteLimit));
        }
        if endpoints.len() > MAX_ENDPOINTS {
            return Err(Error::Host(HostError::EndpointLimit));
        }
        // 伪装的前缀是本机 *自己发布* 的前缀，按设计不进 `routes`（那是「通往别处」
        // 的集合），所以不能要求子集关系。但它仍必须有上界：本机被授权处理的地址范围
        // 之外的前缀一旦进入 NAT，成员就能借它访问管理员从未授权的网络。
        // 「有 NAT 必须有转发」另由 `Desired::validate` 在每次下发时判一次。
        if masquerade.len() > VIEW_CAPACITY - routes.len() {
            return Err(Error::Host(HostError::NatLimit));
        }
        // 没有转发就没有需要伪装的流量，二者是同一个网关状态的两面。
        if !masquerade.is_empty() && !forward {
            return Err(Error::Host(HostError::ForwardLimit));
        }
        for prefix in masquerade {
            // The default route is the exit role, not a network this host is addressed in:
            // `allowed_prefixes` names the private ranges the helper may *own*, and a grant can
            // never contain `/0` because the parser requires a private prefix of length ≥ 1.
            // Requiring it inside a grant would make publishing an exit impossible. What keeps it
            // safe instead is that it needs `forward` above and that the data plane refuses every
            // LAN destination through a default (`exit_blocked`), so it NATs public unicast only.
            // `/0` covers every endpoint by definition, so neither the grant nor the endpoint
            // check can apply to it: it is not a network this host is addressed in, only the role
            // that lets public traffic leave. `forward` is the one condition it must satisfy.
            if prefix.is_default() {
                continue;
            }
            let inside = self
                .allowed_prefixes
                .iter()
                .any(|allowed| allowed.contains(prefix.addr()) && allowed.length <= prefix.prefix_len());
            if !inside {
                return Err(Error::Invalid(HOST_VIEW_OUTSIDE));
            }
            if contains_endpoint(*prefix, endpoints) {
                return Err(Error::Host(HostError::EndpointConflict));
            }
        }
        for route in routes {
            let inside = self
                .allowed_prefixes
                .iter()
                .any(|prefix| prefix.contains(route.addr()) && prefix.length <= route.prefix_len());
            if !inside && !forward {
                return Err(Error::Invalid(HOST_VIEW_OUTSIDE));
            }
            if contains_endpoint(*route, endpoints) {
                return Err(Error::Host(HostError::EndpointConflict));
            }
        }
        Ok(())
    }

    /// Bounded sets, before either half looks at a single entry.
    pub(super) fn check_limits(
        &self,
        addresses: &BTreeSet<IpAddr>,
        routes: &BTreeSet<CidrPrefix>,
        endpoints: &BTreeSet<IpAddr>,
    ) -> Result<()> {
        if addresses.len() > VIEW_CAPACITY {
            return Err(Error::Host(HostError::AddressLimit));
        }
        if routes.len() > VIEW_CAPACITY - addresses.len() {
            return Err(Error::Host(HostError::RouteLimit));
        }
        if endpoints.len() > MAX_ENDPOINTS {
            return Err(Error::Host(HostError::EndpointLimit));
        }
        Ok(())
    }
}

/// 去掉已被父段覆盖的条目，保证查找时只需检查紧邻项。
pub(crate) fn disjoint(prefixes: BTreeSet<CidrPrefix>) -> BTreeSet<CidrPrefix> {
    let mut result = BTreeSet::<CidrPrefix>::new();
    for p in prefixes {
        if !result.last().is_some_and(|prev| prev.covers(&p)) {
            result.insert(p);
        }
    }
    result
}

pub(crate) fn covers(prefixes: &BTreeSet<CidrPrefix>, prefix: CidrPrefix) -> bool {
    prefixes
        .range(..=prefix)
        .next_back()
        .is_some_and(|prev| prev.covers(&prefix))
}

pub(crate) fn overlaps(prefixes: &BTreeSet<CidrPrefix>, prefix: CidrPrefix) -> bool {
    covers(prefixes, prefix) || prefixes.range(prefix..).next().is_some_and(|next| prefix.covers(next))
}

pub(crate) fn pool_routes(
    grants: &BTreeSet<CidrPrefix>,
    pools: impl Iterator<Item = CidrPrefix>,
    safe: impl Fn(CidrPrefix) -> bool,
) -> BTreeSet<CidrPrefix> {
    let mut routes = BTreeSet::new();
    // 两组前缀各自不重叠。每个授权最多在一个更大的池中被枚举一次。
    for pool in pools {
        let mut add = |prefix: CidrPrefix| {
            if prefix.prefix_len() < if prefix.addr().is_ipv4() { 32 } else { 128 } && safe(prefix) {
                routes.insert(prefix);
            }
        };
        if covers(grants, pool) {
            add(pool);
        } else {
            for &grant in grants.range(pool..).take_while(|grant| pool.covers(grant)) {
                add(grant);
            }
        }
    }
    aggregate(routes)
}

/// 输入为互不重叠、按地址排序的前缀。只有同一个父段的左右两半才能消去边界。
pub(crate) fn aggregate(prefixes: BTreeSet<CidrPrefix>) -> BTreeSet<CidrPrefix> {
    let mut merged = BTreeSet::<CidrPrefix>::new();
    for mut right in prefixes {
        while let Some(&left) = merged.last() {
            let len = right.prefix_len();
            if len <= 1 || left.prefix_len() != len {
                break;
            }
            let Ok(parent) = CidrPrefix::new(left.addr(), len - 1) else {
                break;
            };
            if !parent.covers(&right) || !parent.routable() {
                break;
            }
            merged.pop_last();
            right = parent;
        }
        merged.insert(right);
    }
    merged
}

/// Pins the parent of `path` level by level and returns it with the final plain name, so the
/// caller opens the last entry inside an already verified directory.
fn pin_parent<'a>(path: &'a Path, code: &'static str) -> Result<(File, &'a OsStr)> {
    let mut components = canonical_components(path, code)?;
    let name = components.pop().ok_or(Error::Invalid(code))?;
    // O_PATH pins each ancestor for the next openat without granting read access to it.
    let mut directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open("/")
        .map_err(|_| Error::Host(HostError::HostConfigOpen))?;
    check_directory(&directory)?;
    for component in components {
        directory = open_at(
            &directory,
            component,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
        )?;
        check_directory(&directory)?;
    }
    Ok((directory, name))
}

/// Pins one root-owned, group/other-immutable executable, with no path re-resolution afterwards.
/// The descriptor is opened read-only with `O_NOFOLLOW`, `O_NONBLOCK` and `O_CLOEXEC`, so a
/// symlink is refused instead of resolved, a FIFO or device can neither block nor be driven, and
/// the caller can hand exactly this object to exec. The parent calls this only with the path it
/// read from `/proc/self/exe` and still compares the descriptor's device and inode with its own
/// running image.
pub fn executable(path: &Path) -> Result<File> {
    let (directory, name) = pin_parent(path, HOST_EXECUTABLE_PATH).map_err(executable_error)?;
    // The same flags as the document: no symlink is followed, nothing can block, and a privileged
    // parent never acquires a terminal from the path it is about to exec.
    let file = open_at(
        &directory,
        name,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::NOCTTY,
    )
    .map_err(executable_error)?;
    check_executable(&file)?;
    Ok(file)
}

/// The same refusal, named after the executable rather than the administrator document.
fn executable_error(error: Error) -> Error {
    match error {
        Error::Host(code) => Error::Host(match code {
            HostError::HostConfigSymlink => HostError::HostExecutableSymlink,
            HostError::HostConfigDirectory => HostError::HostExecutableDirectory,
            HostError::HostConfigOpen => HostError::HostExecutableOpen,
            other => other,
        }),
        Error::Invalid(code) => Error::Invalid(match code {
            HOST_CONFIG_PATH => HOST_EXECUTABLE_PATH,
            other => other,
        }),
        other => other,
    }
}

/// A root-owned regular file nobody but root may replace: `0755` is fine, a group/other-writable
/// mode or a file nobody may execute is refused. Unlike the document, `0600` is not required.
/// The caller compares this pinned descriptor's device and inode with its own running image.
fn check_executable(file: &File) -> Result<()> {
    let metadata = file
        .metadata()
        .map_err(|_| Error::Host(HostError::HostExecutableOpen))?;
    executable_shape(metadata.is_file(), metadata.uid(), metadata.mode())
}

/// The executable rules without a descriptor, so they are checkable without root.
fn executable_shape(is_file: bool, uid: u32, mode: u32) -> Result<()> {
    if !is_file {
        return Err(Error::Host(HostError::HostExecutableNotFile));
    }
    if uid != ROOT_UID {
        return Err(Error::Host(HostError::HostExecutableOwner));
    }
    if mode & SHARED_WRITE != 0 || mode & 0o111 == 0 {
        return Err(Error::Host(HostError::HostExecutableMode));
    }
    Ok(())
}

/// Splits an absolute path into plain names and refuses everything that is not already canonical.
/// This is a lexical check only: a refused path never causes a file system call, which keeps the
/// rule testable without root and keeps the member path unopened by the privileged side.
fn canonical_components<'a>(path: &'a Path, code: &'static str) -> Result<Vec<&'a OsStr>> {
    let raw = path.as_os_str().as_bytes();
    if raw.is_empty() || raw[0] != b'/' || raw.last() == Some(&b'/') || raw.contains(&0) {
        return Err(Error::Invalid(code));
    }
    let mut components = Vec::new();
    for component in raw[1..].split(|byte| *byte == b'/') {
        if component.is_empty() || component == b".".as_slice() || component == b"..".as_slice() {
            return Err(Error::Invalid(code));
        }
        components.push(OsStr::from_bytes(component));
    }
    Ok(components)
}

fn open_config(path: &Path) -> Result<File> {
    let (directory, name) = pin_parent(path, HOST_CONFIG_PATH)?;
    let file = open_at(
        &directory,
        name,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::NOCTTY,
    )?;
    check_file(&file)?;
    Ok(file)
}

fn tun_name(value: &str) -> Result<String> {
    let bytes = value.as_bytes();
    let valid = (1..=NAME_MAX).contains(&bytes.len())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'_' | b'-'));
    if valid {
        Ok(value.to_owned())
    } else {
        Err(Error::Invalid(HOST_TUN_NAME))
    }
}

fn prefixes(values: &[String]) -> Result<Vec<Prefix>> {
    if values.is_empty() {
        return Err(Error::Invalid(HOST_PREFIX_COUNT));
    }
    let mut prefixes: Vec<Prefix> = Vec::with_capacity(values.len());
    for value in values {
        let prefix = Prefix::parse(value)?;
        if prefixes.iter().any(|known| known.overlaps(&prefix)) {
            return Err(Error::Invalid(HOST_PREFIX_OVERLAP));
        }
        prefixes.push(prefix);
    }
    Ok(prefixes)
}

/// One `openat` relative to a pinned descriptor. `O_NOFOLLOW` makes the named entry itself the
/// only possible target, so a symlink in any position is refused instead of resolved.
fn open_at(directory: &File, name: &OsStr, flags: rustix::fs::OFlags) -> Result<File> {
    if name.as_bytes().contains(&0) {
        return Err(Error::Invalid(HOST_CONFIG_PATH));
    }
    rustix::fs::openat(directory, name, flags, rustix::fs::Mode::empty())
        .map(File::from)
        .map_err(|error| match error {
            rustix::io::Errno::LOOP => Error::Host(HostError::HostConfigSymlink),
            rustix::io::Errno::NOTDIR => Error::Host(HostError::HostConfigDirectory),
            rustix::io::Errno::NAMETOOLONG => Error::Invalid(HOST_CONFIG_PATH),
            _ => Error::Host(HostError::HostConfigOpen),
        })
}

/// Every ancestor of the document must be a real directory that only root can change.
fn check_directory(directory: &File) -> Result<()> {
    let metadata = directory
        .metadata()
        .map_err(|_| Error::Host(HostError::HostConfigOpen))?;
    // O_PATH|O_NOFOLLOW on a link opens the link itself, so this is the link, not its target.
    if metadata.file_type().is_symlink() {
        return Err(Error::Host(HostError::HostConfigSymlink));
    }
    if !metadata.is_dir() || metadata.uid() != ROOT_UID || metadata.mode() & SHARED_WRITE != 0 {
        return Err(Error::Host(HostError::HostConfigDirectory));
    }
    Ok(())
}

/// 策略不含秘密；服务账号只需读权限。
fn check_file(file: &File) -> Result<()> {
    let metadata = file.metadata().map_err(|_| Error::Host(HostError::HostConfigOpen))?;
    if !metadata.is_file() {
        return Err(Error::Host(HostError::HostConfigNotFile));
    }
    if metadata.uid() != ROOT_UID {
        return Err(Error::Host(HostError::HostConfigOwner));
    }
    if !matches!(metadata.mode() & 0o7777, 0o600 | 0o640 | 0o644) {
        return Err(Error::Host(HostError::HostConfigMode));
    }
    if metadata.len() > MAX_BYTES as u64 {
        return Err(Error::Invalid(HOST_CONFIG_SIZE));
    }
    Ok(())
}

/// Bounded read of the verified descriptor only; a file that grew after the metadata check is
/// refused instead of being trusted to its new size.
fn read(mut file: File) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_BYTES {
        return Err(Error::Invalid(HOST_CONFIG_SIZE));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn document(name: &str, prefixes: &[&str]) -> Vec<u8> {
        toml_edit::ser::to_string(&json!({
            "tun_name": name,
            "allowed_prefixes": prefixes,
        }))
        .unwrap()
        .into_bytes()
    }

    fn standard() -> Vec<u8> {
        document("host_test0", &["10.64.0.0/16", "fd00::/8"])
    }

    fn single(prefix: &str) -> Vec<u8> {
        document("tun0", &[prefix])
    }

    /// 断言用标签：文档校验拒绝沿用 `Invalid` 的静态串，宿主失败取变体名。
    fn code<T>(result: Result<T>) -> String {
        match result {
            Ok(_) => "OK".to_owned(),
            Err(Error::Invalid(label)) => label.to_owned(),
            Err(Error::Host(reason)) => format!("{reason:?}"),
            Err(other) => panic!("expected a document or host error, got {other:?}"),
        }
    }

    fn rejection(result: Result<()>) -> String {
        code(result)
    }

    fn set(values: &[&str]) -> BTreeSet<IpAddr> {
        values.iter().map(|value| value.parse().unwrap()).collect()
    }

    #[test]
    fn the_document_is_strict_and_complete() {
        let config = Config::parse(&standard()).expect("a complete document parses");
        assert_eq!(config.tun_name, "host_test0");
        assert_eq!(config.allowed_prefixes.len(), 2);
        let v4 = "10.64.7.9".parse().unwrap();
        assert!(config.allowed_prefixes[0].contains(v4));
        assert!(!config.allowed_prefixes[0].contains("10.65.0.1".parse().unwrap()));
        let v6 = "fd00::1".parse().unwrap();
        assert!(config.allowed_prefixes[1].contains(v6));
        assert!(!config.allowed_prefixes[1].contains("fc00::1".parse().unwrap()));

        let mut unknown = bee_local_config::toml_config::document(&standard()).unwrap();
        unknown["business_pid"] = toml_edit::value(1);
        assert_eq!(code(Config::parse(unknown.to_string().as_bytes())), HOST_CONFIG_JSON);
        for invalid in [
            b"{}".as_slice(),
            br#"{"member_config":"/etc/bee/member.toml","runtime_uid":1000}"#.as_slice(),
            b"[]".as_slice(),
            b"".as_slice(),
        ] {
            assert_eq!(code(Config::parse(invalid)), HOST_CONFIG_JSON);
        }
        // A repeated field is refused by the derived struct decoder, never resolved by "last wins".
        let repeated = "tun_name = 'first'\ntun_name = 'second'\n";
        assert_eq!(code(Config::parse(repeated.as_bytes())), HOST_CONFIG_JSON);
        // A document above the unchanged 64 KiB ceiling is refused before parsing.
        let oversize = vec![b' '; MAX_BYTES + 1];
        let full = vec![b' '; MAX_BYTES];
        assert_eq!(code(Config::parse(&oversize)), HOST_CONFIG_SIZE);
        assert_eq!(code(Config::parse(&full)), HOST_CONFIG_JSON);
    }

    #[test]
    fn inner_mtu_family_accounts_for_transit_routes() {
        let v4 = Config::parse(b"tun_name = 'bee0'\nallowed_prefixes = ['10.0.0.0/8']\n").unwrap();
        assert!(!v4.supports_ipv6(false));
        assert!(v4.supports_ipv6(true));
        assert!(Config::defaults().unwrap().supports_ipv6(false));
    }

    #[test]
    fn coexist_is_optional_and_parses_numeric_and_text_marks() {
        assert!(Config::parse(&standard()).unwrap().coexist.is_empty());
        let config = Config::parse(&with_coexist(&[
            "fwmark = 0x80000\nmask = '0xff0000'\npriority = 1",
            "fwmark = '34'\nmask = 0xffffffff\npriority = 32765",
            "fwmark = 0\nmask = '0XFF'\npriority = 5200",
        ]))
        .unwrap();
        assert_eq!(config.coexist[0].fwmark, 0x80000);
        assert_eq!(config.coexist[0].mask, 0xff0000);
        assert_eq!(config.coexist[1].fwmark, 34);
        assert_eq!(config.coexist[1].mask, u32::MAX);
        assert_eq!(config.coexist[2].fwmark, 0);
    }

    fn with_coexist(entries: &[&str]) -> Vec<u8> {
        let mut document = standard();
        for entry in entries {
            document.extend_from_slice(format!("\n[[coexist]]\n{entry}\n").as_bytes());
        }
        document
    }

    #[test]
    fn coexist_rejects_bad_selectors_priorities_and_extra_fields() {
        for mark in ["-1", "4294967296", "'+1'", "' 1'", "'0x'", "'0xg'", "'1_0'", "true"] {
            let doc = with_coexist(&[&format!("fwmark = {mark}\nmask = 255\npriority = 5200")]);
            assert_eq!(code(Config::parse(&doc)), HOST_CONFIG_JSON, "{mark}");
        }
        for (mask, expected) in [
            ("0", "HOST_COEXIST_MARK"),
            ("'0xfe'", "HOST_COEXIST_MARK"),
            ("'-1'", HOST_CONFIG_JSON),
        ] {
            let doc = with_coexist(&[&format!("fwmark = 1\nmask = {mask}\npriority = 5200")]);
            assert_eq!(code(Config::parse(&doc)), expected);
        }
        for priority in [0, 32766, 32767, u32::MAX] {
            let doc = with_coexist(&[&format!("fwmark = 1\nmask = 255\npriority = {priority}")]);
            assert_eq!(code(Config::parse(&doc)), "HOST_COEXIST_PRIORITY");
        }
        let valid = "fwmark = 1\nmask = 255\npriority = 5200";
        assert_eq!(code(Config::parse(&with_coexist(&[valid; 2]))), "HOST_COEXIST_PRIORITY");
        assert_eq!(
            code(Config::parse(&with_coexist(&[valid; MAX_COEXIST + 1]))),
            "HOST_COEXIST_COUNT"
        );
        for field in ["to = '10.0.0.0/8'", "mask = 1"] {
            assert_eq!(
                code(Config::parse(&with_coexist(&[&format!("{valid}\n{field}")]))),
                HOST_CONFIG_JSON
            );
        }
    }

    /// The standard document with one raw `tun_gso` fragment spliced in, so a type error or a
    /// repeated key is the only thing the parse can observe.
    fn with_gso(fragment: &str) -> Vec<u8> {
        format!("tun_gso = {fragment}\n{}", String::from_utf8(standard()).unwrap()).into_bytes()
    }

    #[test]
    fn gso_is_optional_and_defaults_to_auto() {
        assert_eq!(Config::parse(&standard()).unwrap().tun_gso, None);
        assert_eq!(Config::parse(&with_gso("true")).unwrap().tun_gso, Some(true));
        assert_eq!(Config::parse(&with_gso("false")).unwrap().tun_gso, Some(false));
        // Only a TOML boolean is accepted; nothing is coerced from a string or a number.
        for invalid in ["\"true\"", "1", "0", "null", "[]", "{}"] {
            assert_eq!(code(Config::parse(&with_gso(invalid))), HOST_CONFIG_JSON, "{invalid}");
        }
        // The optional field does not relax the document: a repeated key is still refused instead
        // of being resolved by "last wins".
        assert_eq!(
            code(Config::parse(&with_gso("true\ntun_gso = false"))),
            HOST_CONFIG_JSON
        );
        // Nor does it change any other check or widen the accepted view. The neighbours below are
        // the same refusals with the flag absent, off and on.
        for fragment in ["false", "true"] {
            let text = String::from_utf8(with_gso(fragment)).unwrap();
            let broken = text.replace("\"fd00::/8\"", "\"fe80::/10\"");
            assert_eq!(code(Config::parse(broken.as_bytes())), HOST_PREFIX_SCOPE, "{fragment}");
            let unknown = format!("business_pid = 1\n{text}");
            assert_eq!(code(Config::parse(unknown.as_bytes())), HOST_CONFIG_JSON, "{fragment}");
            let config = Config::parse(text.as_bytes()).expect("an accepted document");
            assert_eq!(config.allowed_prefixes.len(), 2);
            let empty: BTreeSet<IpAddr> = BTreeSet::new();
            let no_routes: BTreeSet<CidrPrefix> = BTreeSet::new();
            assert!(
                config
                    .check_addresses(&set(&["10.64.3.4", "fd00::abcd"]), &no_routes, &empty)
                    .is_ok()
            );
            assert_eq!(
                rejection(config.check_addresses(&set(&["8.8.8.8"]), &no_routes, &empty)),
                HOST_VIEW_OUTSIDE
            );
        }
    }

    #[test]
    fn all_removed_privilege_separation_fields_are_reported() {
        let mut bytes = standard();
        bytes.extend_from_slice(b"member_config = '/etc/bee/member.toml'\nruntime_uid = 1\nruntime_gid = 2\n");
        let error = Config::parse(&bytes).err().unwrap().to_string();
        for field in REMOVED_FIELDS {
            assert!(error.contains(field), "{error}");
        }
    }

    #[test]
    fn the_interface_name_is_bounded_ascii() {
        for name in ["t", "tun0", "member_host-1", "0123456789abcde"] {
            assert_eq!(code(Config::parse(&document(name, &["10.0.0.0/8"]))), "OK", "{name}");
        }
        for name in [
            "",
            "0123456789abcdef",
            "tun 0",
            "tun/0",
            "tun.0",
            "tun:0",
            "tunnél",
            "tun\n0",
        ] {
            assert_eq!(
                code(Config::parse(&document(name, &["10.0.0.0/8"]))),
                HOST_TUN_NAME,
                "{name}"
            );
        }
    }

    #[test]
    fn prefixes_are_parsed_private_and_disjoint() {
        assert!(Config::defaults().unwrap().pool_grants().is_empty());
        let left = CidrPrefix::new("10.7.0.0".parse().unwrap(), 17).unwrap();
        let right = CidrPrefix::new("10.7.128.0".parse().unwrap(), 17).unwrap();
        let whole = Config::parse(&single("10.7.0.0/16")).unwrap().pool_grants();
        assert_eq!(pool_routes(&whole, [right, left].into_iter(), |_| true), whole);
        let blocked = disjoint(BTreeSet::from([
            left,
            CidrPrefix::new("10.6.0.0".parse().unwrap(), 15).unwrap(),
        ]));
        assert!(pool_routes(&whole, [left, right].into_iter(), |p| !overlaps(&blocked, p)).is_empty());
        assert!(overlaps(&BTreeSet::from([right]), *whole.first().unwrap()));
        assert_eq!(
            pool_routes(&whole, [left, right].into_iter(), |p| p != right),
            BTreeSet::from([left])
        );
        assert_eq!(
            pool_routes(&BTreeSet::from([right]), whole.into_iter(), |_| true),
            BTreeSet::from([right])
        );
        let split = Config::parse(&document("tun0", &["10.7.128.0/17", "10.7.0.0/17", "10.8.0.0/17"])).unwrap();
        assert_eq!(
            split.pool_grants(),
            BTreeSet::from([
                CidrPrefix::new("10.7.0.0".parse().unwrap(), 16).unwrap(),
                CidrPrefix::new("10.8.0.0".parse().unwrap(), 17).unwrap(),
            ])
        );
        for prefix in [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "fd00::/8",
            "fc00::/7",
            "10.1.2.0/24",
            "10.0.0.1/32",
            "fd00::1/128",
            // Different spellings of the same parsed prefix are the same policy decision.
            "FD00::/8",
            "fd42:0006::/32",
            "fd42:6:0:0:0:0:0:0/32",
            "fd00:0:0:0::/8",
            "10.0.0.0/08",
            "10.0.0.0/+8",
        ] {
            assert_eq!(code(Config::parse(&single(prefix))), "OK", "{prefix}");
        }
        for prefix in [
            "",
            "10.0.0.0",
            "/8",
            "10.0.0.0/",
            "10.0.0.0/33",
            "0.0.0.0/0",
            "010.0.0.0/8",
            "10.0.0.0/24/8",
            "fd00::/129",
            "example/8",
            // The standard IPv4 parser rejects leading-zero octets, so these stay format errors.
            "10.064.0.0/16",
        ] {
            assert_eq!(code(Config::parse(&single(prefix))), HOST_PREFIX_FORMAT, "{prefix}");
        }
        for prefix in [
            "10.1.2.3/24",
            "172.16.5.7/12",
            "fd00::1/64",
            "fd42::6/32",
            // The parsed address does not sit on that boundary.
            "10.0.0.1/8",
        ] {
            assert_eq!(code(Config::parse(&single(prefix))), HOST_PREFIX_HOST_BITS, "{prefix}");
        }
        // Zero/default, public, and supernets that cross out of a private block.
        for prefix in [
            "0.0.0.0/1",
            "128.0.0.0/1",
            "0.0.0.0/4",
            "0.0.0.0/8",
            "12.0.0.0/6",
            "172.0.0.0/8",
            "192.0.0.0/8",
            "192.168.0.0/15",
            "8.8.8.0/24",
            "172.32.0.0/16",
            "192.169.0.0/16",
            "::/1",
            "f000::/4",
            "fc00::/6",
            "fe00::/7",
            "fe80::/10",
        ] {
            assert_eq!(code(Config::parse(&single(prefix))), HOST_PREFIX_SCOPE, "{prefix}");
        }
        for pair in [
            ["10.0.0.0/8", "10.1.0.0/16"],
            ["10.0.0.0/8", "10.0.0.0/8"],
            ["10.0.0.0/8", "10.0.0.0/08"],
            ["fd00::/8", "fd00:1::/32"],
            ["fd00::/8", "FD00::/8"],
            ["fc00::/7", "fd00::/8"],
        ] {
            assert_eq!(
                code(Config::parse(&document("tun0", &pair))),
                HOST_PREFIX_OVERLAP,
                "{pair:?}"
            );
        }
        assert_eq!(
            code(Config::parse(&document(
                "tun0",
                &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fd00::/8"]
            ))),
            "OK"
        );
    }

    #[test]
    fn prefixes_are_required_and_not_limited_by_count() {
        assert_eq!(code(Config::parse(&document("tun0", &[]))), HOST_PREFIX_COUNT);
        let many: Vec<String> = (0..17).map(|index| format!("10.{index}.0.0/16")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(
            Config::parse(&document("tun0", &many)).unwrap().allowed_prefixes.len(),
            17
        );
        let full: Vec<String> = (0..16).map(|index| format!("10.{index}.0.0/16")).collect();
        let full: Vec<&str> = full.iter().map(String::as_str).collect();
        assert_eq!(code(Config::parse(&document("tun0", &full))), "OK");
    }

    /// `10.64.0.0/16` addresses, and `198.51.x.y` endpoints, both counted by index.
    fn counted(first: u8, second: u8, count: usize) -> BTreeSet<IpAddr> {
        (0..count)
            .map(|index| {
                let high = u8::try_from(index / 256).expect("fits one octet");
                let low = u8::try_from(index % 256).expect("fits one octet");
                IpAddr::V4(Ipv4Addr::new(first, second, high, low))
            })
            .collect()
    }

    fn routes(values: &BTreeSet<IpAddr>) -> BTreeSet<CidrPrefix> {
        values
            .iter()
            .map(|address| {
                let len = if address.is_ipv4() { 32 } else { 128 };
                CidrPrefix::new(*address, len).unwrap()
            })
            .collect()
    }

    fn routes_of(values: &[&str]) -> BTreeSet<CidrPrefix> {
        // `10.64.0.0/16` and `fd00::/8` are prefixes here, not host addresses: parse the length
        // that is written, defaulting to a full-length host only when none is given.
        values
            .iter()
            .map(|value| {
                let (address, len) = value.split_once('/').unwrap_or((value, ""));
                let address: IpAddr = address.parse().unwrap();
                let len = if len.is_empty() {
                    if address.is_ipv4() { 32 } else { 128 }
                } else {
                    len.parse().unwrap()
                };
                CidrPrefix::new(address, len).unwrap()
            })
            .collect()
    }

    #[test]
    fn the_requested_view_is_bounded_and_disjoint() {
        let config = Config::parse(&standard()).unwrap();
        let empty: BTreeSet<IpAddr> = BTreeSet::new();
        let no_routes: BTreeSet<CidrPrefix> = BTreeSet::new();
        assert!(config.check_addresses(&empty, &no_routes, &empty).is_ok());
        let addresses = counted(10, 64, VIEW_CAPACITY);
        let route_set = routes(&counted(10, 64, VIEW_CAPACITY));
        let endpoints = counted(198, 51, MAX_ENDPOINTS);
        let beyond_legacy_limit = counted(198, 51, 513);
        assert_eq!(beyond_legacy_limit.len(), 513);
        config
            .check_addresses(&empty, &no_routes, &beyond_legacy_limit)
            .unwrap();
        let last = routes_of(&["198.51.2.0"]);
        assert_eq!(
            rejection(config.check_gateway(&last, &no_routes, true, &beyond_legacy_limit)),
            "EndpointConflict"
        );
        let mut guard = crate::host::guard::Guard::default();
        guard.set_endpoints(beyond_legacy_limit.clone()).unwrap();
        assert_eq!(guard.endpoints(), &beyond_legacy_limit);
        assert_eq!(
            rejection(guard.protect(last, &beyond_legacy_limit, true)),
            "UnderlayRouteConflict"
        );
        assert!(guard.failed());
        assert!(config.check_addresses(&addresses, &no_routes, &empty).is_ok());
        assert!(config.check_addresses(&empty, &route_set, &empty).is_ok());
        assert!(config.check_addresses(&empty, &no_routes, &endpoints).is_ok());
        assert_eq!(
            rejection(config.check_addresses(&counted(10, 64, VIEW_CAPACITY + 1), &no_routes, &empty)),
            "AddressLimit"
        );
        assert_eq!(
            rejection(config.check_addresses(&empty, &routes(&counted(10, 64, VIEW_CAPACITY + 1)), &empty)),
            "RouteLimit"
        );
        assert_eq!(
            rejection(config.check_addresses(&empty, &no_routes, &counted(198, 51, MAX_ENDPOINTS + 1))),
            "EndpointLimit"
        );
        let shared = set(&["10.64.0.1"]);
        assert_eq!(
            rejection(config.check_addresses(&shared, &routes(&shared), &empty)),
            HOST_VIEW_OVERLAP
        );
    }

    #[test]
    fn the_view_stays_inside_the_administered_prefixes() {
        let config = Config::parse(&standard()).unwrap();
        let empty: BTreeSet<IpAddr> = BTreeSet::new();
        let no_routes: BTreeSet<CidrPrefix> = BTreeSet::new();
        for value in ["10.65.0.1", "11.0.0.1", "fc00::1", "2001:db8::1", "fe80::1"] {
            assert_eq!(
                rejection(config.check_addresses(&set(&[value]), &no_routes, &empty)),
                HOST_VIEW_OUTSIDE,
                "{value}"
            );
            assert_eq!(
                rejection(config.check_gateway(&routes_of(&[value]), &no_routes, false, &empty)),
                HOST_VIEW_OUTSIDE,
                "{value}"
            );
        }
        assert!(
            config
                .check_addresses(&set(&["10.64.3.4", "fd00::abcd"]), &no_routes, &empty)
                .is_ok()
        );
        assert!(
            config
                .check_gateway(&routes_of(&["10.64.9.9", "fd00::9"]), &no_routes, false, &empty)
                .is_ok()
        );
    }

    #[test]
    fn underlay_endpoints_cannot_be_installed_locally() {
        let config = Config::parse(&standard()).unwrap();
        let endpoints = set(&["10.64.9.9", "fd00::9"]);
        let none = BTreeSet::new();
        assert_eq!(
            rejection(config.check_addresses(&set(&["10.64.9.9"]), &none, &endpoints)),
            "EndpointConflict"
        );
        assert_eq!(
            rejection(config.check_gateway(&routes_of(&["fd00::9"]), &BTreeSet::new(), false, &endpoints)),
            "EndpointConflict"
        );
        // An endpoint that is not installed is the normal case.
        assert!(
            config
                .check_addresses(
                    &set(&["10.64.9.8"]),
                    &routes_of(&["10.64.9.7"]),
                    &set(&["192.0.2.7", "fd00::9"])
                )
                .is_ok()
        );
    }

    /// A published prefix is deliberately *not* in `routes` (that set is "routes to somewhere
    /// else"), so masquerade can never be a subset of it. The policy only bounds the set; the
    /// NAT-without-forward pairing is enforced once in `Desired::validate`.
    #[test]
    fn a_published_prefix_may_be_masqueraded_without_being_a_route() {
        let config = Config::parse(&standard()).unwrap();
        let empty: BTreeSet<IpAddr> = BTreeSet::new();
        let no_routes: BTreeSet<CidrPrefix> = BTreeSet::new();
        // Masquerade present while routes is empty: allowed, because the prefix is the node's own.
        assert!(
            config
                .check_gateway(&no_routes, &routes_of(&["10.64.0.0"]), true, &empty)
                .is_ok()
        );
        // NAT without forwarding is still refused here.
        assert_eq!(
            rejection(config.check_gateway(&no_routes, &routes_of(&["10.64.0.0"]), false, &empty)),
            "ForwardLimit"
        );
        // The bound still applies.
        let too_many: BTreeSet<CidrPrefix> = (0..=VIEW_CAPACITY)
            .map(|index| {
                let address = std::net::Ipv4Addr::new(
                    10,
                    64,
                    u8::try_from(index / 256).unwrap(),
                    u8::try_from(index % 256).unwrap(),
                );
                CidrPrefix::new(IpAddr::V4(address), 32).unwrap()
            })
            .collect();
        assert_eq!(too_many.len(), VIEW_CAPACITY + 1);
        assert_eq!(
            rejection(config.check_gateway(&no_routes, &too_many, true, &empty)),
            "NatLimit"
        );
    }

    /// Masquerade is not a subset of `routes`, so it needs its own bound: a prefix outside the
    /// administrator's grant would let a member reach a network this host was never allowed to
    /// touch, and NAT would silently make it work.
    #[test]
    fn a_masqueraded_prefix_must_stay_inside_the_host_grant() {
        let config = Config::parse(&standard()).unwrap();
        let empty: BTreeSet<IpAddr> = BTreeSet::new();
        let no_routes: BTreeSet<CidrPrefix> = BTreeSet::new();
        // Inside the grant: allowed. This is the gateway's own LAN.
        assert!(
            config
                .check_gateway(&no_routes, &routes_of(&["10.64.0.0/16"]), true, &empty)
                .is_ok()
        );
        // Outside it: refused, even though forwarding is on.
        assert_eq!(
            rejection(config.check_gateway(&no_routes, &routes_of(&["10.99.0.0/16"]), true, &empty)),
            HOST_VIEW_OUTSIDE
        );
        // A wider prefix that merely contains a granted address is not inside the grant.
        assert_eq!(
            rejection(config.check_gateway(&no_routes, &routes_of(&["10.0.0.0/8"]), true, &empty)),
            HOST_VIEW_OUTSIDE
        );
        // The default route is the exit role: a grant can never contain it, so it is admitted by
        // `forward` alone. Without forwarding it is still refused (nothing to masquerade).
        assert!(
            config
                .check_gateway(&no_routes, &routes_of(&["0.0.0.0/0"]), true, &empty)
                .is_ok(),
            "an exit node must be able to publish the default route"
        );
        let default_only = routes_of(&["0.0.0.0/0"]);
        assert_eq!(
            rejection(config.check_gateway(&no_routes, &default_only, false, &empty)),
            "ForwardLimit"
        );
        // An endpoint inside a masqueraded prefix is a conflict: the broad NAT prefix would
        // swallow this host's own real endpoint.
        assert_eq!(
            rejection(config.check_gateway(&no_routes, &routes_of(&["10.64.0.0/16"]), true, &set(&["10.64.3.9"]))),
            "EndpointConflict"
        );
    }

    #[test]
    fn the_shared_executable_pin_uses_the_same_trusted_walk() {
        for path in [
            "",
            "mesh-lab",
            "./mesh-lab",
            "/mesh-lab/",
            "/usr/../mesh-lab",
            "/usr//mesh-lab",
            "/",
        ] {
            assert_eq!(code(executable(Path::new(path))), HOST_EXECUTABLE_PATH, "{path}");
        }
        assert_eq!(
            code(executable(Path::new(OsStr::from_bytes(b"/mesh\0lab")))),
            HOST_EXECUTABLE_PATH
        );
        // Only a canonical path reaches the pin, and a missing entry is a refused open.
        let missing = code(executable(Path::new("/mesh-lab-absent-binary")));
        assert!(
            missing == "HostExecutableOpen" || missing == "HostExecutableDirectory",
            "{missing}"
        );
    }

    #[test]
    fn the_executable_must_be_unreplaceable_by_non_root() {
        // Synthetic facts: a real 0755 root file cannot be created without root.
        assert_eq!(code(executable_shape(true, 0, 0o100755)), "OK");
        assert_eq!(code(executable_shape(true, 0, 0o100700)), "OK");
        assert_eq!(code(executable_shape(true, 0, 0o100550)), "OK");
        assert_eq!(code(executable_shape(false, 0, 0o100755)), "HostExecutableNotFile");
        for uid in [1, 1000, u32::MAX] {
            assert_eq!(
                code(executable_shape(true, uid, 0o100755)),
                "HostExecutableOwner",
                "{uid}"
            );
        }
        for mode in [0o100775, 0o100757, 0o100777, 0o100664, 0o100644] {
            assert_eq!(code(executable_shape(true, 0, mode)), "HostExecutableMode", "{mode:o}");
        }
        // Root's own mode is irrelevant: the document loader keeps its stricter 0600 rule.
    }

    #[test]
    fn the_configuration_path_is_checked_before_any_file_io() {
        for path in [
            "",
            "host.toml",
            "./host.toml",
            "/host.toml/",
            "/",
            "/./host.toml",
            "/../host.toml",
            "/etc/../host.toml",
            "/etc//host.toml",
            "/etc/./host.toml",
        ] {
            assert_eq!(code(Config::load(Path::new(path))), HOST_CONFIG_PATH, "{path}");
        }
        let nul = Path::new(OsStr::from_bytes(b"/host\0.json"));
        assert_eq!(code(Config::load(nul)), HOST_CONFIG_PATH);
        // Only a canonical path reaches the pin, and a missing component is a refused open, not a
        // lexical refusal. A host whose `/` is not root-owned would report the directory rule.
        let missing = code(Config::load(Path::new("/mesh-host-policy-absent/host.toml")));
        assert!(
            missing == "HostConfigOpen" || missing == "HostConfigDirectory",
            "{missing}"
        );
    }

    fn with_peering_routing(extra: &str) -> Vec<u8> {
        let mut document = standard();
        document.extend_from_slice(
            format!("\n[peering_routing]\ntable = 100\nsource_priority = 10000\nfallback_priority = 10256\n{extra}\n")
                .as_bytes(),
        );
        document
    }

    #[test]
    fn peering_routing_is_optional_and_strictly_validated() {
        let config = Config::parse(&standard()).unwrap();
        assert!(config.peering_routing.is_none());
        assert_eq!(config.peering_table(), None);
        let config = Config::parse(&with_peering_routing("")).unwrap();
        assert_eq!(
            config.peering_routing,
            Some(PeeringRouting {
                table: 100,
                source_priority: 10000,
                fallback_priority: 10256,
            })
        );
        assert_eq!(config.peering_table(), Some(100));
        let with_fields = |table: u32, source: u32, fallback: u32, extra: &str| -> Vec<u8> {
            let mut doc = standard();
            doc.extend_from_slice(
                format!(
                    "\n[peering_routing]\ntable = {table}\nsource_priority = {source}\nfallback_priority = {fallback}\n{extra}\n"
                )
                .as_bytes(),
            );
            doc
        };
        for table in [0, 253, 254, 255, 256, u32::MAX] {
            assert_eq!(
                code(Config::parse(&with_fields(table, 10000, 10256, ""))),
                HOST_PEERING_TABLE,
                "{table}"
            );
        }
        assert_eq!(
            code(Config::parse(&with_fields(100, 10000, 10256, "unknown = 1"))),
            HOST_CONFIG_JSON
        );
        for (source, fallback) in [(0, 10256), (32766, 10256), (10000, 10255), (10000, 32766)] {
            assert_eq!(
                code(Config::parse(&with_fields(100, source, fallback, ""))),
                HOST_PEERING_PRIORITY,
                "{source}/{fallback}"
            );
        }
        // coexist 与源规则或目的规则共用保留区间时拒绝。
        for priority in [10100, 10300] {
            let mut doc = standard();
            doc.extend_from_slice(format!("\n[[coexist]]\nfwmark = 1\nmask = 255\npriority = {priority}\n").as_bytes());
            doc.extend_from_slice(
                b"\n[peering_routing]\ntable = 100\nsource_priority = 10000\nfallback_priority = 10256\n",
            );
            assert_eq!(code(Config::parse(&doc)), HOST_PEERING_PRIORITY, "{priority}");
        }
    }

    #[test]
    fn peering_routing_checks_counts_priority_ranges_and_source_grant() {
        let config = Config::parse(&with_peering_routing("")).unwrap();
        let empty = BTreeSet::new();
        let source_prefix = |value: &str| {
            let (address, length) = value.split_once('/').unwrap();
            CidrPrefix::new(address.parse().unwrap(), length.parse().unwrap()).unwrap()
        };
        let sources = BTreeSet::from([source_prefix("10.64.0.0/16")]);
        let imports = BTreeSet::from([source_prefix("10.64.0.0/24")]);
        config.check_peering(&sources, &imports).unwrap();
        assert_eq!(
            code(config.check_peering(&BTreeSet::from([source_prefix("192.168.1.0/24")]), &empty)),
            HOST_VIEW_OUTSIDE
        );
        assert_eq!(
            code(
                config
                    .check_peering(&BTreeSet::from([source_prefix("10.64.0.0/16")]), &empty)
                    .map(|_| ())
            ),
            "OK"
        );
        // 129 个源规则加 129 个导入前缀各两条目的规则，超过单实例 256 条上限。
        let many_sources: BTreeSet<_> = (0..129)
            .map(|index| CidrPrefix::new(IpAddr::from([10, 64, index as u8, 0]), 24).unwrap())
            .collect();
        assert_eq!(many_sources.len(), 129);
        let many_imports: BTreeSet<_> = (0..129)
            .map(|index| CidrPrefix::new(IpAddr::from([10, 99, index as u8, 0]), 24).unwrap())
            .collect();
        let routing = config.peering_routing.unwrap();
        assert_eq!(routing.source_priority, 10000);
        // allowed_prefixes 不覆盖这些 10.99 前缀，但容量判断先于源前缀授权的是源前缀检查；
        // 直接按两类计数之和判断容量。
        assert_eq!(
            code(config.check_peering(&many_sources, &many_imports)),
            "PolicyRuleLimit"
        );
        let narrow = Config::parse(&with_peering_routing("")).unwrap();
        let mut tight = narrow.clone();
        tight.peering_routing = Some(PeeringRouting {
            table: 100,
            source_priority: 10000,
            fallback_priority: 32765,
        });
        let two_sources = BTreeSet::from([source_prefix("10.64.0.0/25"), source_prefix("10.64.0.128/25")]);
        assert_eq!(
            code(tight.check_peering(&two_sources, &imports)),
            HOST_PEERING_PRIORITY,
            "one import needs two rules and overflows the main boundary"
        );
        assert_eq!(code(tight.check_peering(&two_sources, &empty)), "OK");
    }
}
