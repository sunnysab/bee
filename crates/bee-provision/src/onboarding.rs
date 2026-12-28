//! 从可信网络配置创建设备身份、发现材料和本地成员配置。
//!
//! 管理员维护的网络配置钉住 Authority 与 bootstrap 身份。这两个入口只读取该文档、设备身份
//! 和一张 Authority 签发的票据，写出身份与成员配置；不建立成员连接或 TUN。profile 里的域名
//! 候选地址会触发一次有界的系统解析，解析结果只作候选地址，对端身份仍由 profile 钉住，
//! 不从票据参数或 DNS 结果推断。
use crate::device as common;
#[cfg(windows)]
mod windows;
#[cfg(target_os = "linux")]
use bee_core::UncertainOperation;
use bee_core::{
    Error, Result, RpcFailure,
    identity::{Identity, node_id},
    membership::Ticket,
    transport::is_unicast_target,
};
#[cfg(all(feature = "connectivity", target_os = "linux"))]
use bee_local_config::discovery::{DiscoverySecret, DiscoverySeeds};
use bee_local_config::identity;
#[cfg(target_os = "linux")]
use bee_local_config::network_registry::Instance;
#[cfg(target_os = "linux")]
use bee_local_config::toml_config::ConfigValue;
use common::{MAX_ENDPOINTS, decode, protected, ticket_file, unicast};
#[cfg(target_os = "linux")]
use common::{MAX_MEMBER_CONFIG, checked_config_output, hex, path_text};
use common::{bind_addresses, checked_directory, wall};
use serde::Deserialize;
#[cfg(target_os = "linux")]
use std::{
    collections::BTreeMap,
    fs::{DirBuilder, File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
};
use std::{
    fs,
    io::ErrorKind,
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    path::{Path, PathBuf},
};

/// 管理员文档的保护上限；未知字段和超长内容一律拒绝。
const MAX_PROFILE: usize = 64 * 1024;
/// 与 `Ticket::verify` 接受的 Authority 集合上限一致。
const MAX_AUTHORITIES: usize = 4;
const MAX_ALIAS: usize = 128;
/// profile 可以为私有 DHT 钉住的最多受信 bootstrap 地址数，与成员配置的 `dht.bootstrap` 一致。
pub(crate) const MAX_DHT_BOOTSTRAP: usize = 8;

/// 仅校验主机名格式，不执行 DNS 查询。
pub(crate) fn valid_dht_name(value: &str) -> bool {
    let Some((host, port)) = value.rsplit_once(':') else {
        return false;
    };
    !host.is_empty()
        && host.parse::<IpAddr>().is_err()
        && !host.bytes().any(|b| b.is_ascii_whitespace() || b == b':' || b == 0)
        && port.parse::<u16>().is_ok_and(|port| port != 0)
}

/// 管理员文档。`deny_unknown_fields` 让拼错或扩展的字段直接失败，不回落到默认值。
///
/// `scope` 是旧版文档遗留的可选标签：`"loopback"` 仍然把每个地址约束在 loopback 上，
/// `"isolated"` / `"native"` 只是部署自己的名字，被接受并忽略，其它拼写仍然拒绝。
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfile {
    #[serde(default = "default_alias")]
    alias: String,
    network: String,
    authorities: Vec<String>,
    bootstrap: RawBootstrap,
    bind: Vec<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    announce: Option<bool>,
    bootstrap_endpoints: Option<Vec<String>>,
    dht_bootstrap: Option<Vec<String>>,
}

fn default_alias() -> String {
    "bee".to_owned()
}

/// bootstrap 只来自管理员钉住的这份声明：公钥和它对应的票据文件。
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBootstrap {
    public: String,
    ticket_file: PathBuf,
}

/// 已校验的网络配置。所有值都来自管理员文档，命令行的 `--bootstrap` 只替换候选地址。
///
/// 地址只按单播形状校验，不按部署范围划分：loopback、私网、共享地址空间与公网单播都是
/// 可以出现在 profile 里的目标。`loopback_only` 只服务旧版 `"scope": "loopback"` 文档，
/// 让既有配置保持它自己声明的约束。
///
/// `announce` 只在启用 DHT 后端时可读：没有该后端时 `member join`／`member discovery` 不会写出公告字段，
/// 因此这里也保留字段却无人读取。`cfg_attr` 让 `--no-default-features` 构建，无需为一条
/// 只在缺失特性下才出现的路径放宽任何 lint。
#[cfg_attr(windows, allow(dead_code))]
pub struct Profile {
    alias: String,
    network: bee_core::NetworkId,
    authorities: Vec<[u8; 32]>,
    bootstrap_public: [u8; 32],
    bootstrap_ticket: PathBuf,
    bind: Vec<String>,
    loopback_only: bool,
    #[cfg_attr(not(feature = "connectivity-dht"), allow(dead_code))]
    announce: bool,
    endpoints: Vec<SocketAddr>,
    dht_bootstrap: Vec<String>,
    /// 由调用方提示用户的旧版范围标签。
    ignored_scope: Option<&'static str>,
}

/// `--bootstrap` 与 `bootstrap_endpoints` 的共用入口：字面地址只做策略校验，只有真正的域名
/// 才进入一次有界解析。DNS 只提供候选地址，对端身份仍由 profile 钉住的公钥决定。
fn resolve(text: &str, loopback_only: bool) -> std::result::Result<Vec<SocketAddr>, ()> {
    match text.parse::<SocketAddr>() {
        Ok(address) => Ok(vec![unicast(address, loopback_only)?]),
        Err(_) => resolve_name(text, loopback_only),
    }
}

/// 同一套解析规则，公开给 `network profile`：它写的 `--endpoint` 就是 `member join` 稍后读回的同一个
/// `HOST:PORT` 字段，两边不能各有一份“什么算地址”的判定。返回全部候选地址，调用方决定是
/// 否接受多个答案。
#[cfg(target_os = "linux")]
pub(crate) fn resolve_bootstrap(text: &str) -> Option<Vec<SocketAddr>> {
    resolve(text, false).ok()
}

fn resolve_name(text: &str, loopback_only: bool) -> std::result::Result<Vec<SocketAddr>, ()> {
    let mut endpoints = Vec::new();
    for candidate in text.to_socket_addrs().map_err(|_| ())?.take(MAX_ENDPOINTS + 1) {
        endpoints.push(unicast(candidate, loopback_only)?);
    }
    bounded(endpoints)
}

/// 每个 bootstrap 的候选地址恰好 1..=4 个且互不重复，不接受其它数量。
fn bounded(mut endpoints: Vec<SocketAddr>) -> std::result::Result<Vec<SocketAddr>, ()> {
    endpoints.sort_unstable();
    endpoints.dedup();
    if endpoints.is_empty() || endpoints.len() > MAX_ENDPOINTS {
        return Err(());
    }
    Ok(endpoints)
}

impl Profile {
    /// 读取并校验管理员文档。任何失败都不写文件、不建目录。
    pub fn load(path: &Path) -> Result<Self> {
        if !path.is_absolute() {
            return Err(Error::Rpc(RpcFailure::BadOnboardingPath));
        }
        Self::parse(&protected(path, MAX_PROFILE, RpcFailure::UnsafeNetworkProfileFile)?)
    }

    pub fn ignored_scope(&self) -> Option<&'static str> {
        self.ignored_scope
    }

    /// 校验一份已经读出的文档字节，检查项与 `load` 完全相同。生成器在写盘之前用它复核
    /// 自己要写出的字节，因此不会留下校验不通过的文档。
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_PROFILE {
            return Err(Error::Rpc(RpcFailure::BadNetworkProfile));
        }
        let document =
            bee_local_config::toml_config::document(bytes).map_err(|_| Error::Rpc(RpcFailure::BadNetworkProfile))?;
        let keys_allowed =
            |table: &toml_edit::Table, allowed: &[&str]| table.iter().all(|(key, _)| allowed.contains(&key));
        let bootstrap_allowed = match document.as_table().get("bootstrap") {
            Some(toml_edit::Item::Table(table)) => keys_allowed(table, &["public", "ticket_file"]),
            Some(toml_edit::Item::Value(toml_edit::Value::InlineTable(table))) => {
                table.iter().all(|(key, _)| matches!(key, "public" | "ticket_file"))
            }
            _ => true,
        };
        if !keys_allowed(
            document.as_table(),
            &[
                "alias",
                "network",
                "authorities",
                "bootstrap",
                "bind",
                "scope",
                "announce",
                "bootstrap_endpoints",
                "dht_bootstrap",
            ],
        ) || !bootstrap_allowed
        {
            return Err(Error::Rpc(RpcFailure::BadNetworkProfileField));
        }
        let raw: RawProfile = bee_local_config::toml_config::from_document(&document)
            .map_err(|_| Error::Rpc(RpcFailure::BadNetworkProfile))?;
        if raw.alias.is_empty()
            || raw.alias.len() > MAX_ALIAS
            || !raw
                .alias
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        {
            return Err(Error::Rpc(RpcFailure::BadNetworkProfileAlias));
        }
        let network =
            bee_core::encoding::decode(&raw.network).ok_or(Error::Rpc(RpcFailure::BadNetworkProfileNetwork))?;
        if network == [0; 6] {
            return Err(Error::Rpc(RpcFailure::BadNetworkProfileNetwork));
        }
        if !(1..=MAX_AUTHORITIES).contains(&raw.authorities.len()) {
            return Err(Error::Rpc(RpcFailure::BadNetworkProfileAuthorities));
        }
        let mut authorities = Vec::with_capacity(raw.authorities.len());
        for value in &raw.authorities {
            let authority = decode(value).ok_or(Error::Rpc(RpcFailure::BadNetworkProfileAuthorities))?;
            if authority == [0; 32] || authorities.contains(&authority) {
                return Err(Error::Rpc(RpcFailure::BadNetworkProfileAuthorities));
            }
            authorities.push(authority);
        }
        let bootstrap_public =
            decode(&raw.bootstrap.public).ok_or(Error::Rpc(RpcFailure::BadNetworkProfileBootstrap))?;
        if bootstrap_public == [0; 32] || !raw.bootstrap.ticket_file.is_absolute() {
            return Err(Error::Rpc(RpcFailure::BadNetworkProfileBootstrap));
        }
        let (loopback_only, announce, ignored_scope) = match raw.scope.as_deref().map(str::trim) {
            // 旧版文档的 `"loopback"` 仍然描述它自己声明的约束；其它已知拼写只是部署名字。
            None | Some("") => (false, false, None),
            Some("loopback") => (true, false, None),
            Some("isolated") => (false, false, Some("isolated")),
            Some("native") => (false, false, Some("native")),
            Some(_) => return Err(Error::Rpc(RpcFailure::BadNetworkProfileScope)),
        };
        let announce = raw.announce.unwrap_or(announce);
        let bind = bind_addresses(raw.bind.iter().map(String::as_str), loopback_only)
            .map_err(|_| Error::Rpc(RpcFailure::BadNetworkProfileBind))?;
        let endpoints = match raw.bootstrap_endpoints.as_deref() {
            None => Vec::new(),
            Some(values) => {
                if values.is_empty() || values.len() > MAX_ENDPOINTS {
                    return Err(Error::Rpc(RpcFailure::BadNetworkProfileEndpoints));
                }
                let mut resolved = Vec::new();
                for value in values {
                    resolved.extend(
                        resolve(value, loopback_only)
                            .map_err(|_| Error::Rpc(RpcFailure::BadNetworkProfileEndpoints))?,
                    );
                }
                bounded(resolved).map_err(|_| Error::Rpc(RpcFailure::BadNetworkProfileEndpoints))?
            }
        };
        // Preserve DNS names for the discovery worker; the legacy loopback scope is literal-only.
        let dht_bootstrap = match raw.dht_bootstrap.as_deref() {
            None => Vec::new(),
            Some(values) => {
                if values.is_empty() || values.len() > MAX_DHT_BOOTSTRAP {
                    return Err(Error::Rpc(RpcFailure::BadNetworkProfileDht));
                }
                let mut parsed = Vec::with_capacity(values.len());
                for value in values {
                    if let Ok(endpoint) = value.parse::<SocketAddr>() {
                        if !is_unicast_target(endpoint) || (loopback_only && !endpoint.ip().is_loopback()) {
                            return Err(Error::Rpc(RpcFailure::BadNetworkProfileDht));
                        }
                    } else if loopback_only || !valid_dht_name(value) {
                        return Err(Error::Rpc(RpcFailure::BadNetworkProfileDht));
                    }
                    parsed.push(value.clone());
                }
                parsed
            }
        };
        Ok(Self {
            alias: raw.alias,
            network,
            authorities,
            bootstrap_public,
            bootstrap_ticket: raw.bootstrap.ticket_file,
            bind,
            loopback_only,
            announce,
            endpoints,
            dht_bootstrap,
            ignored_scope,
        })
    }
}

/// 建立设备身份。已存在的身份文件绝不被替换，也不重新生成密钥。
pub fn initialize(profile: &Profile, directory: &Path) -> Result<InitializedDevice> {
    let network = profile.network;
    let directory = checked_directory(directory)?;
    let path = directory.join("identity");
    // 身份缺失不表示设备是新的。不要为留有历史的目录生成另一份身份。
    for (entry, conflict) in [
        (path.as_path(), RpcFailure::InitIdentityExists),
        (directory.join("state").as_path(), RpcFailure::StatePairMismatch),
    ] {
        match fs::symlink_metadata(entry) {
            Ok(_) => return Err(Error::Rpc(conflict)),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    let device = identity::create(&path).map_err(|error| match error {
        Error::Io(error) if error.kind() == ErrorKind::AlreadyExists => Error::Rpc(RpcFailure::InitIdentityExists),
        other => other,
    })?;
    Ok(InitializedDevice {
        node_id: device.id(),
        public: device.public(),
        network_id: network,
        identity_file: path,
    })
}

pub struct InitializedDevice {
    pub node_id: bee_core::NodeId,
    pub public: [u8; 32],
    pub network_id: bee_core::NetworkId,
    pub identity_file: PathBuf,
}

/// 钉住的 bootstrap 身份只来自 profile：票据文件存在时用它证明该公钥仍由 Authority 授权。
///
/// 票据文件不存在时返回 `Ok(None)`。需要可核验票据的入口自己把 `None` 判成错误：`member discovery`
/// 总是如此，`member join` 只在 profile 声明了受信的私有发现时如此。错误码与 `member join` 保持同一个。
fn pinned_bootstrap(profile: &Profile, device: &Identity) -> Result<Option<Ticket>> {
    let pinned = match ticket_file(&profile.bootstrap_ticket) {
        Ok(ticket) => ticket,
        Err(Error::Io(error)) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if pinned.claims.subject != profile.bootstrap_public || pinned.claims.revoked {
        return Err(Error::Rpc(RpcFailure::JoinBootstrapIdentityMismatch));
    }
    pinned.verify(profile.network, &profile.authorities, wall()?)?;
    if node_id(&pinned.claims.subject) == device.id() {
        return Err(Error::Rpc(RpcFailure::JoinBootstrapIdentityMismatch));
    }
    Ok(Some(pinned))
}

/// `member join` 写出成员配置的位置。
#[derive(Clone, Copy)]
pub enum JoinTarget<'a> {
    /// 状态目录里的 `member.toml`，旧用法不变。
    Member,
    /// 状态目录里的 `node.toml`，由 `--node-config` 选择。
    Node,
    /// `--config-output` 给出的显式路径。
    Path(&'a Path),
}

pub struct TicketJoin<'a> {
    pub ticket_path: &'a Path,
    pub directory: &'a Path,
    pub bootstrap: Option<&'a str>,
    pub binds: &'a [&'a str],
    #[cfg(target_os = "linux")]
    pub announce: bool,
    pub target: JoinTarget<'a>,
    #[cfg(target_os = "linux")]
    pub instance: Option<&'a Instance>,
    #[cfg(target_os = "linux")]
    pub replace: bool,
}

pub struct TicketInstallation {
    pub node_id: bee_core::NodeId,
    pub network_id: bee_core::NetworkId,
    pub config_path: PathBuf,
    pub bootstraps: Vec<SocketAddr>,
}

/// 从既有身份、Authority 票据和管理员钉住的配置写出成员配置。
///
/// profile 声明了私有 DHT bootstrap 时，成员配置只接线到 `member discovery` 已经建立的密钥与种子：
/// 只向钉住的受信 bootstrap 查询，`announce` 取 profile 的声明。这里不证明查询成功，
/// 也不证明两端可以互通。
///
/// Windows 需要完整成员包中的 member.tckt 和已钉住的引导票据，由成员包安装器建立治理与服务状态。
/// 以下配置替换、实例和私有发现选项仅适用于 Linux。
/// 每个输入都先校验完，最后才独占建立本机配置；重复执行只会拒绝，不会覆盖或
/// 重建任何既有状态。
///
/// `announce` 是公告开关：`--announce` 或 profile 的 `announce = true` 任一为真都允许公告，
/// 否则保持关闭。它只写进 `connectivity.dht`，不改变其它字段或检查。
///
/// `replace_config` 是操作员改变监听地址或固定 bootstrap 的唯一入口：它先备份旧文档，再原子
/// 替换；其余检查与首次 join 一字不变，`state/`、身份、票据与发现材料都不被触碰。
///
/// `output.target` 决定写出位置：默认是状态目录里的 `member.toml`，`--node-config` 换成同目录
/// 的 `node.toml`，`--config-output` 则用操作员给出的绝对路径。显式路径只要求书写即规范、
/// 文件名可用、直属目录是当前账号所有的真实目录且无组和其他访问；不创建父链、不修改目录
/// 权限，也不代表打包的服务会自动读取它。
pub fn join_with_ticket(profile: &Profile, output: TicketJoin<'_>) -> Result<TicketInstallation> {
    let TicketJoin {
        ticket_path,
        directory,
        bootstrap,
        binds: bind,
        ..
    } = output;
    let directory = checked_directory(directory)?;
    // 显式路径是输入的一部分：和其它输入一样先校验完，再读身份或票据。
    #[cfg(target_os = "linux")]
    if let JoinTarget::Path(path) = output.target {
        checked_config_output(path)?;
    }
    if !ticket_path.is_absolute() {
        return Err(Error::Rpc(RpcFailure::BadOnboardingPath));
    }
    let identity_path = directory.join("identity");
    #[cfg(windows)]
    let _inputs = windows::pin_inputs(&identity_path, ticket_path, &profile.bootstrap_ticket)?;
    let device = match identity::load(&identity_path) {
        Ok(device) => device,
        Err(Error::Io(error)) if error.kind() == ErrorKind::NotFound => {
            return Err(Error::Rpc(RpcFailure::JoinIdentityRequired));
        }
        Err(error) => return Err(error),
    };
    let ticket = ticket_file(ticket_path)?;
    if ticket.claims.subject != device.public() || ticket.claims.revoked || ticket.claims.network != profile.network {
        return Err(Error::Rpc(RpcFailure::JoinTicketMismatch));
    }
    let wall = wall()?;
    ticket.verify(profile.network, &profile.authorities, wall)?;
    // bootstrap 身份只来自 profile；票据文件存在时用它证明钉住的公钥仍由 Authority 授权。
    // profile 声明了受信的私有发现时，这份钉住必须可核验，缺票据就不写出成员配置；
    // 未声明私有发现时沿用既有行为，允许票据文件缺失。
    if pinned_bootstrap(profile, &device)?.is_none() && !profile.dht_bootstrap.is_empty() {
        return Err(Error::Rpc(RpcFailure::JoinBootstrapIdentityMismatch));
    }
    let binds = if bind.is_empty() {
        profile.bind.clone()
    } else {
        bind_addresses(bind.iter().copied(), profile.loopback_only)
            .map_err(|_| Error::Rpc(RpcFailure::JoinBindAddress))?
    };
    let endpoints = match bootstrap {
        Some(text) => resolve(text, profile.loopback_only).map_err(|_| Error::Rpc(RpcFailure::JoinBootstrapAddress))?,
        None if profile.endpoints.is_empty() => {
            return Err(Error::Rpc(RpcFailure::JoinBootstrapAddress));
        }
        None => profile.endpoints.clone(),
    };
    #[cfg(windows)]
    {
        windows::install(profile, output, &ticket, &binds, endpoints)
    }
    #[cfg(target_os = "linux")]
    install_linux(profile, output, &directory, &device, binds, endpoints)
}

#[cfg(target_os = "linux")]
fn install_linux(
    profile: &Profile,
    output: TicketJoin<'_>,
    directory: &Path,
    device: &Identity,
    binds: Vec<String>,
    endpoints: Vec<SocketAddr>,
) -> Result<TicketInstallation> {
    let identity_path = directory.join("identity");
    let ticket_path = output.ticket_path;
    #[cfg(feature = "connectivity-dht")]
    let announce = output.announce;
    // profile 声明了私有 DHT 时，成员配置只能接线到已经建立的发现材料；这里只做只读校验，
    // 既不创建密钥或种子，也不证明向 bootstrap 的查询能够成功。
    #[cfg(feature = "connectivity-dht")]
    let dht = if profile.dht_bootstrap.is_empty() {
        None
    } else {
        let secret_file = directory.join("discovery.secret");
        DiscoverySecret::load(&secret_file, profile.network)
            .map_err(|_| Error::Rpc(RpcFailure::JoinDiscoveryRequired))?;
        let seeds_file = directory.join("discovery.seeds");
        DiscoverySeeds::load(&seeds_file, profile.network, device.id())
            .map_err(|_| Error::Rpc(RpcFailure::JoinDiscoveryRequired))?;
        // 公告开关来自 profile：`member join` 不替操作员打开 DHT 公告，但也不会把它写成固定值。
        // 已退役的 `allow_unverified_announce` 不再写出：公告路径自己比对 DHT 已确认的
        // WAN 元组，成员配置里留一个兼容用的死键只会让读者以为它还管着什么。
        let mut dht = BTreeMap::new();
        dht.insert("secret_file".into(), path_text(&secret_file).into());
        dht.insert("seeds_file".into(), path_text(&seeds_file).into());
        dht.insert(
            "bootstrap".into(),
            ConfigValue::Array(profile.dht_bootstrap.iter().cloned().map(ConfigValue::from).collect()),
        );
        dht.insert("announce".into(), ConfigValue::Bool(announce || profile.announce));
        let mut connectivity = BTreeMap::new();
        connectivity.insert("dht".into(), ConfigValue::Table(dht));
        Some(ConfigValue::Table(connectivity))
    };
    #[cfg(not(feature = "connectivity-dht"))]
    if !profile.dht_bootstrap.is_empty() {
        // 没有 DHT 后端时不能悄悄丢掉 profile 的私有发现声明。
        return Err(Error::Rpc(RpcFailure::ConnectivityFeatureDisabled));
    }
    #[cfg(not(feature = "connectivity-dht"))]
    let dht: Option<ConfigValue> = None;
    let config_path = match output.target {
        JoinTarget::Member => directory.join("member.toml"),
        JoinTarget::Node => directory.join("node.toml"),
        JoinTarget::Path(path) => path.to_path_buf(),
    };
    let existing = fs::symlink_metadata(&config_path).is_ok();
    if existing && !output.replace {
        return Err(Error::Rpc(RpcFailure::JoinConfigExists));
    }
    // 首次启动要在这里建立状态；既有状态的目录只做只读检查，不补建任何文件。
    let state = directory.join("state");
    match fs::symlink_metadata(&state) {
        Ok(metadata) => {
            if !metadata.is_dir()
                || metadata.file_type().is_symlink()
                || metadata.uid() != rustix::process::geteuid().as_raw()
                || metadata.permissions().mode() & 0o077 != 0
            {
                return Err(Error::Rpc(RpcFailure::UnsafeStateDirectory));
            }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            DirBuilder::new().mode(0o700).create(&state)?;
        }
        Err(error) => return Err(error.into()),
    }
    let mut member = member_document(profile, &identity_path, ticket_path, &state, &binds, &endpoints, dht);
    let defaults = bee_local_config::network_registry::MemberPaths::for_config(&config_path)?;
    if identity_path == defaults.identity_file {
        member.remove("identity_file");
    }
    if ticket_path == defaults.ticket_file {
        member.remove("ticket_file");
    }
    if state == defaults.state_dir {
        member.remove("state_dir");
    }
    if let Some(instance) = output.instance {
        let socket = instance.member_socket();
        member.insert("control_socket", ConfigValue::String(path_text(&socket)));
    }
    if output.replace && existing {
        replace_config_file(&config_path, member, output.instance.is_none())?;
    } else {
        write_config(&config_path, &member)?;
    }
    Ok(TicketInstallation {
        node_id: device.id(),
        network_id: profile.network,
        config_path,
        bootstraps: endpoints,
    })
}

pub struct DiscoveryFiles {
    pub network_id: bee_core::NetworkId,
    pub secret_file: PathBuf,
    pub seeds_file: PathBuf,
    pub bootstrap: Vec<String>,
    pub announce: bool,
}

/// 建立受信节点私有的 DHT 发现材料：一份 74 字节密钥记录和一份只含钉住 bootstrap 的种子列表。
///
/// 成员只向 profile 钉住的受信 bootstrap 查询；公告是操作员的显式选择，`--announce` 或
/// profile 里的 `announce = true` 任一为真就允许公告，否则保持关闭。公告之后仍要由成员
/// 自己的公告路径比对 DHT 已确认的 WAN 元组。这一步只建立发现材料与 `member join` 的配置接线，
/// 不证明查询成功，也不证明两端可以互通。
///
/// 失败时撤销本次创建的密钥；外部导入源和已有密钥从不删除。
#[cfg(feature = "connectivity")]
pub fn discovery(profile: &Profile, directory: &Path, announce: bool, import: Option<&Path>) -> Result<DiscoveryFiles> {
    let directory = checked_directory(directory)?;
    let identity_path = directory.join("identity");
    let device = match identity::load(&identity_path) {
        Ok(device) => device,
        Err(Error::Io(error)) if error.kind() == ErrorKind::NotFound => {
            return Err(Error::Rpc(RpcFailure::DiscoveryIdentityRequired));
        }
        Err(error) => return Err(error),
    };
    if profile.dht_bootstrap.is_empty() {
        return Err(Error::Rpc(RpcFailure::DiscoveryProfileRequired));
    }
    // 种子只收录一个身份可核验的受信 bootstrap：票据缺失或与 profile 不符都不建立材料。
    let ticket =
        pinned_bootstrap(profile, &device)?.ok_or(Error::Rpc(RpcFailure::DiscoveryBootstrapIdentityMismatch))?;
    let secret_file = directory.join("discovery.secret");
    let seeds_file = directory.join("discovery.seeds");
    #[cfg(windows)]
    bee_local_config::discovery::publish_discovery(&directory, profile.network, device.id(), &[ticket], import)?;
    #[cfg(target_os = "linux")]
    {
        let created = if let Some(import) = import {
            let source = DiscoverySecret::load(import, profile.network)?;
            if import == secret_file {
                false
            } else {
                source.copy_to(&secret_file).map_err(discovery_secret_error)?;
                true
            }
        } else {
            drop(DiscoverySecret::create(&secret_file, profile.network).map_err(discovery_secret_error)?);
            true
        };
        if let Err(error) = DiscoverySeeds::create(&seeds_file, profile.network, device.id(), &[ticket]) {
            let error = match error {
                Error::Io(error) if error.kind() == ErrorKind::AlreadyExists => {
                    Error::Rpc(RpcFailure::DiscoverySeedsExists)
                }
                other => other,
            };
            return Err(if created {
                let cleanup = common::remove_and_sync(&[secret_file.as_path()], &[]);
                common::publish_cleanup_error(&secret_file, error, cleanup)
            } else {
                error
            });
        }
    }
    // 只报告路径和网络，密钥字节从不出现在输出里。
    Ok(DiscoveryFiles {
        network_id: profile.network,
        secret_file,
        seeds_file,
        bootstrap: profile.dht_bootstrap.clone(),
        announce: announce || profile.announce,
    })
}

#[cfg(all(feature = "connectivity", target_os = "linux"))]
fn discovery_secret_error(error: Error) -> Error {
    match error {
        Error::Io(error) if error.kind() == ErrorKind::AlreadyExists => Error::Rpc(RpcFailure::DiscoverySecretExists),
        other => other,
    }
}

/// 未启用 `connectivity` 时没有可用的发现材料实现，入口直接拒绝而不是假装成功。
#[cfg(not(feature = "connectivity"))]
pub fn discovery(
    _profile: &Profile,
    _directory: &Path,
    _announce: bool,
    _import: Option<&Path>,
) -> Result<DiscoveryFiles> {
    Err(Error::Rpc(RpcFailure::ConnectivityFeatureDisabled))
}

#[cfg(target_os = "linux")]
fn member_bytes(member: &ConfigValue) -> Result<Vec<u8>> {
    let bad = || Error::Rpc(RpcFailure::JoinConfigInvalid);
    let mut doc = toml_edit::ser::to_document(member).map_err(|_| bad())?;
    let bootstraps = std::mem::take(&mut doc["bootstraps"])
        .into_array_of_tables()
        .map_err(|_| bad())?;
    doc["bootstraps"] = toml_edit::Item::ArrayOfTables(bootstraps);
    if doc.contains_key("connectivity") {
        let mut connectivity = std::mem::take(&mut doc["connectivity"])
            .into_table()
            .map_err(|_| bad())?;
        let dht = std::mem::take(&mut connectivity["dht"])
            .into_table()
            .map_err(|_| bad())?;
        connectivity["dht"] = toml_edit::Item::Table(dht);
        doc["connectivity"] = toml_edit::Item::Table(connectivity);
    }
    let first = doc
        .iter()
        .find(|(_, item)| item.is_value())
        .map(|(key, _)| key.to_owned())
        .ok_or_else(bad)?;
    for (key, comment) in [
        ("alias", "本成员的本地别名。"),
        ("identity_file", "成员私钥文件的绝对路径。"),
        ("ticket_file", "本成员票据文件的绝对路径。"),
        ("roots", "受信任的 Authority 公钥列表。"),
        ("state_dir", "成员持久状态目录的绝对路径。"),
        ("bind", "本成员监听地址列表。"),
        ("initialize", "首次启动允许初始化；恢复由持久首启标记控制。"),
        ("control_socket", "同用户管理控制 socket 的绝对路径。"),
    ] {
        if !doc.contains_key(key) {
            continue;
        }
        let comment = if key == first {
            format!("Bee 成员配置；请以 0600 权限保护此文件。\n此文件仅供本节点使用，不随治理在网络内同步。\n{comment}")
        } else {
            comment.to_owned()
        };
        bee_local_config::toml_config::comment_field(doc.as_table_mut(), key, &comment).map_err(|_| bad())?;
    }
    for bootstrap in doc["bootstraps"].as_array_of_tables_mut().ok_or_else(bad)?.iter_mut() {
        bee_local_config::toml_config::comment_section(bootstrap, "受信的引导节点。 ");
        bee_local_config::toml_config::comment_field(bootstrap, "ticket_file", "引导节点的票据路径。")
            .map_err(|_| bad())?;
        bee_local_config::toml_config::comment_field(bootstrap, "endpoints", "引导节点的候选地址。")
            .map_err(|_| bad())?;
    }
    if let Some(connectivity) = doc.get_mut("connectivity").and_then(toml_edit::Item::as_table_mut) {
        bee_local_config::toml_config::comment_section(connectivity, "成员自动发现配置。");
        let dht = connectivity["dht"].as_table_mut().ok_or_else(bad)?;
        bee_local_config::toml_config::comment_section(dht, "私有 DHT 发现与公告配置。");
        for (key, comment) in [
            ("secret_file", "私有发现密钥文件的绝对路径。"),
            ("seeds_file", "受信发现种子文件的绝对路径。"),
            ("bootstrap", "受信 DHT 引导节点地址列表。"),
            ("announce", "是否允许公告本成员。"),
        ] {
            bee_local_config::toml_config::comment_field(dht, key, comment).map_err(|_| bad())?;
        }
    }
    let bytes = doc.to_string().into_bytes();
    if bytes.len() > MAX_MEMBER_CONFIG
        || bee_local_config::toml_config::deserialize::<ConfigValue>(&bytes).map_err(|_| bad())? != *member
    {
        return Err(bad());
    }
    Ok(bytes)
}

/// 新成员配置只建立一次：`O_EXCL`、0600、不跟随符号链接，并且内容与目录一起落盘。
#[cfg(target_os = "linux")]
fn write_config(path: &Path, member: &ConfigValue) -> Result<()> {
    let bytes = member_bytes(member)?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| match error.kind() {
            ErrorKind::AlreadyExists => Error::Rpc(RpcFailure::JoinConfigExists),
            _ => Error::from(error),
        })?;
    let written = (|| {
        file.write_all(&bytes)?;
        file.sync_all()?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if let Err(error) = written {
        drop(file);
        return Err(common::publish_cleanup_error(
            path,
            error,
            common::remove_and_sync(&[path], &[]),
        ));
    }
    Ok(())
}

/// 首次 `member join` 与显式改写的唯一构造点：两条路径写出同一份字段和取值。
///
/// `initialize` 仍写 `true`：恢复与否由 `service/.first-start` 决定，不由这份文档里的开关决定。
#[cfg(target_os = "linux")]
fn table<const N: usize>(entries: [(&str, ConfigValue); N]) -> ConfigValue {
    ConfigValue::Table(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
}

#[cfg(target_os = "linux")]
fn member_document(
    profile: &Profile,
    identity_path: &Path,
    ticket_path: &Path,
    state: &Path,
    binds: &[String],
    endpoints: &[SocketAddr],
    dht: Option<ConfigValue>,
) -> ConfigValue {
    let mut entries = BTreeMap::new();
    entries.insert("alias".into(), ConfigValue::String(profile.alias.clone()));
    entries.insert("identity_file".into(), ConfigValue::String(path_text(identity_path)));
    entries.insert("ticket_file".into(), ConfigValue::String(path_text(ticket_path)));
    entries.insert(
        "roots".into(),
        ConfigValue::Array(
            profile
                .authorities
                .iter()
                .map(|authority| ConfigValue::String(hex(authority)))
                .collect(),
        ),
    );
    entries.insert("state_dir".into(), ConfigValue::String(path_text(state)));
    entries.insert(
        "bind".into(),
        ConfigValue::Array(binds.iter().cloned().map(ConfigValue::String).collect()),
    );
    entries.insert(
        "bootstraps".into(),
        ConfigValue::Array(vec![table([
            ("ticket_file", ConfigValue::String(path_text(&profile.bootstrap_ticket))),
            (
                "endpoints",
                ConfigValue::Array(
                    endpoints
                        .iter()
                        .map(|endpoint| ConfigValue::String(endpoint.to_string()))
                        .collect(),
                ),
            ),
        ])]),
    );
    if let Some(dht) = dht {
        entries.insert("connectivity".into(), dht);
    }
    entries.insert("initialize".into(), ConfigValue::Bool(true));
    entries.insert(
        "control_socket".into(),
        ConfigValue::String(path_text(&Instance::for_network(profile.network).member_socket())),
    );
    ConfigValue::Table(entries)
}

#[cfg(target_os = "linux")]
#[derive(Debug, thiserror::Error)]
#[error("JOIN_CONFIG_PREVIOUS_KEPT: {0}")]
struct PublishedConfigError(#[source] Error);

/// 显式改写既有本机配置：旧文档先备份成同目录的 `<name>.previous`，新文档在
/// 同目录里新建、`fsync` 后 `rename` 覆盖，最后 `fsync` 目录。
///
/// 同一目录内的 `rename` 是原子的：读者要么看到旧文档，要么看到完整的新文档。备份名在
/// 原文件名后追加 `.previous`，不用 `with_extension`：显式路径的文件名可以不是 `.toml`，
/// 换扩展名会让 `a.txt` 和 `a.toml` 抢同一份备份。备份用 `create_new`，更早的备份存在时
/// 整个命令拒绝，不会覆盖上一份证据。`state/`、`identity`、票据与发现材料都不在这里触碰。
///
/// 失败时是否删掉本次备份取决于替换是否已经生效：`rename` 生效后旧文档就不在了，备份是
/// 唯一的回滚依据，因此即使后面的目录 `fsync` 失败也必须保留它，并按结果未知返回；只有
/// 替换尚未生效时才清理临时文件和备份。
#[cfg(target_os = "linux")]
fn replace_config_file(path: &Path, mut member: ConfigValue, preserve_socket: bool) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut previous_name = path
        .file_name()
        .ok_or(Error::Rpc(RpcFailure::BadOnboardingPath))?
        .to_os_string();
    previous_name.push(".previous");
    let previous = path.with_file_name(previous_name);
    let mut backup = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&previous)
        .map_err(|error| match error.kind() {
            ErrorKind::AlreadyExists => Error::Rpc(RpcFailure::JoinConfigExists),
            _ => Error::from(error),
        })?;
    let mut temporary_guard: Option<PathBuf> = None;
    let mut committed = false;
    let replaced = (|| -> Result<()> {
        let old = protected(path, MAX_MEMBER_CONFIG, RpcFailure::JoinConfigRequired)?;
        if preserve_socket {
            let config: ConfigValue = bee_local_config::toml_config::deserialize(&old)
                .map_err(|_| Error::Rpc(RpcFailure::JoinConfigInvalid))?;
            if let Some(socket) = config.get("control_socket") {
                let path = socket
                    .as_str()
                    .filter(|s| Path::new(s).is_absolute())
                    .ok_or(Error::Rpc(RpcFailure::JoinControlSocket))?;
                member.insert("control_socket", ConfigValue::String(path.to_owned()));
            } else {
                member.remove("control_socket");
            }
        }
        let bytes = member_bytes(&member)?;
        backup.write_all(&old)?;
        backup.sync_all()?;
        let temporary = parent.join(format!(
            ".bee-member-{}-{:x}",
            std::process::id(),
            u64::from_be_bytes(bee_core::random::<8>()?)
        ));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temporary)?;
        temporary_guard = Some(temporary.clone());
        file.write_all(&bytes)?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)?;
        committed = true;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    drop(backup);
    match replaced {
        Ok(()) => Ok(()),
        Err(error) => {
            if committed {
                return Err(UncertainOperation::ProvisionPublish.caused_by_path(path, PublishedConfigError(error)));
            }
            // 替换尚未生效：清理临时文件和本次备份；清理失败保留两个原因并报告结果未知。
            let mut files = Vec::with_capacity(2);
            if let Some(temporary) = temporary_guard.as_deref() {
                files.push(temporary);
            }
            files.push(previous.as_path());
            let cleanup = common::remove_and_sync(&files, &[]);
            Err(common::publish_cleanup_error(path, error, cleanup))
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn bind_entries_validate_addresses_and_interface_names() {
        use common::bind_entry;
        for valid in [
            "192.0.2.1:47817",
            "[2001:db8::1]:47817",
            "eno1:47817",
            "en_1.2-3:1",
            "abcdefghijklmno:65535",
        ] {
            assert!(bind_entry(valid, false).is_ok(), "{valid}");
        }
        for invalid in [
            "bad/name:47817",
            ":47817",
            "é:47817",
            "eno1:0",
            "192.0.2.1:0",
            "abcdefghijklmnop:47817",
            "eno1:65536",
        ] {
            assert!(bind_entry(invalid, false).is_err(), "{invalid}");
        }
        assert!(bind_entry("eno1:47817", true).is_err());
    }

    #[test]
    fn member_document_preserves_profile_alias_and_bind() {
        let source = format!(
            "alias = \"lab-home\"\nnetwork = \"{}\"\nauthorities = [\"{}\"]\nbind = [\"eno1:47817\"]\n[bootstrap]\npublic = \"{}\"\nticket_file = \"/bootstrap.ticket\"\n",
            "01".repeat(6),
            "02".repeat(32),
            "03".repeat(32),
        );
        let profile = Profile::parse(source.as_bytes()).unwrap();
        let member = member_document(
            &profile,
            Path::new("/identity"),
            Path::new("/ticket"),
            Path::new("/state"),
            &profile.bind,
            &["127.0.0.1:47818".parse().unwrap()],
            None,
        );
        let bytes = member_bytes(&member).unwrap();
        let parsed: ConfigValue = bee_local_config::toml_config::deserialize(&bytes).unwrap();
        assert_eq!(parsed["alias"], "lab-home");
        assert_eq!(parsed["bind"][0], "eno1:47817");
        let default_profile = Profile::parse(source.split_once('\n').unwrap().1.as_bytes()).unwrap();
        assert_eq!(default_profile.alias, "bee");
    }
}
