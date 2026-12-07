//! `bee member init` and `bee member join` create a device identity and member configuration.
//!
//! 管理员维护的网络配置钉住 Authority 与 bootstrap 身份。这两个入口只读取该文档、设备身份
//! 和一张 Authority 签发的票据，写出身份与成员配置；不建立成员连接或 TUN。profile 里的域名
//! 候选地址会触发一次有界的系统解析，解析结果只作候选地址，对端身份仍由 profile 钉住，
//! 不从票据参数或 DNS 结果推断。
mod package;
use bee_core::{
    Error, Result,
    identity::{Identity, node_id},
    membership::{TICKET_LEN, Ticket},
    transport::is_unicast_target,
};
#[cfg(feature = "connectivity")]
use bee_node::connectivity::{DiscoverySecret, DiscoverySeeds};
use bee_node::identity;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    net::{IpAddr, SocketAddr, SocketAddrV4, ToSocketAddrs},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

/// 管理员文档的保护上限；未知字段和超长内容一律拒绝。
const MAX_PROFILE: usize = 64 * 1024;
/// 与成员配置的 `MAX_BIND_ADDRESSES` 一致。
pub(crate) const MAX_BIND: usize = 4;
/// 与成员配置的 `MAX_NEIGHBOR_ENDPOINTS` 一致。
const MAX_ENDPOINTS: usize = 4;
/// 与 `Ticket::verify` 接受的 Authority 集合上限一致。
const MAX_AUTHORITIES: usize = 4;
const MAX_ALIAS: usize = 128;
/// profile 可以为私有 DHT 钉住的最多受信 bootstrap 地址数，与成员配置的 `dht.bootstrap` 一致。
const MAX_DHT_BOOTSTRAP: usize = 8;
/// 由 `packaging/systemd/bee.service` 的 `RuntimeDirectory=bee` 提供的固定路径。
const CONTROL_SOCKET: &str = "/run/bee/member.sock";
/// 成员配置读取与备份的上限；超过即拒绝，不把整份文件读进内存。
const MAX_MEMBER_CONFIG: usize = 64 * 1024;

/// Shape-check a hostname without performing DNS during provisioning.
pub(crate) fn valid_dht_name(value: &str) -> bool {
    let Some((host, port)) = value.rsplit_once(':') else {
        return false;
    };
    !host.is_empty()
        && host.parse::<IpAddr>().is_err()
        && !host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b == b':' || b == 0)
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
pub(crate) struct Profile {
    alias: String,
    network: [u8; 32],
    authorities: Vec<[u8; 32]>,
    bootstrap_public: [u8; 32],
    bootstrap_ticket: PathBuf,
    bind: Vec<String>,
    loopback_only: bool,
    #[cfg_attr(not(feature = "connectivity-dht"), allow(dead_code))]
    announce: bool,
    endpoints: Vec<SocketAddr>,
    dht_bootstrap: Vec<String>,
    /// 旧版文档里已被忽略的 `"scope"` 标签，`load` 用它决定是否在 stderr 提示一次。
    ignored_scope: Option<&'static str>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn decode(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    let mut bytes = [0; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}

fn wall() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid("CLOCK"))?
        .as_secs())
}

fn path_text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// 只接受字面地址：单播、非 unspecified、端口非零。
fn unicast(address: SocketAddr, loopback_only: bool) -> std::result::Result<SocketAddr, ()> {
    if !is_unicast_target(address) || (loopback_only && !address.ip().is_loopback()) {
        return Err(());
    }
    Ok(address)
}

#[derive(PartialEq, Eq)]
enum BindEntry<'a> {
    Address(SocketAddr),
    Interface(&'a str),
}

fn bind_entry(text: &str, loopback_only: bool) -> std::result::Result<BindEntry<'_>, ()> {
    if let Ok(socket) = text.parse::<SocketAddr>() {
        return unicast(socket, loopback_only).map(BindEntry::Address);
    }
    let (name, port) = text.rsplit_once(':').ok_or(())?;
    if loopback_only
        || !(1..=15).contains(&name.len())
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        || !port.parse::<u16>().is_ok_and(|port| port != 0)
    {
        return Err(());
    }
    Ok(BindEntry::Interface(text))
}

pub(crate) fn bind_addresses<'a>(
    values: impl ExactSizeIterator<Item = &'a str>,
    loopback_only: bool,
) -> std::result::Result<Vec<String>, usize> {
    if !(1..=MAX_BIND).contains(&values.len()) {
        return Err(0);
    }
    let mut entries = Vec::with_capacity(values.len());
    for (index, text) in values.enumerate() {
        if loopback_only && matches!(bind_entry(text, false), Ok(BindEntry::Interface(_))) {
            eprintln!(
                "loopback scope only accepts loopback addresses; interface form is unavailable"
            );
            return Err(index);
        }
        let entry = bind_entry(text, loopback_only).map_err(|()| index)?;
        if entries.contains(&entry) {
            return Err(index);
        }
        entries.push(entry);
    }
    Ok(entries
        .into_iter()
        .map(|entry| match entry {
            BindEntry::Address(address) => address.to_string(),
            BindEntry::Interface(text) => text.to_owned(),
        })
        .collect())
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
pub(crate) fn resolve_bootstrap(text: &str) -> Option<Vec<SocketAddr>> {
    resolve(text, false).ok()
}

fn resolve_name(text: &str, loopback_only: bool) -> std::result::Result<Vec<SocketAddr>, ()> {
    let mut endpoints = Vec::new();
    for candidate in text
        .to_socket_addrs()
        .map_err(|_| ())?
        .take(MAX_ENDPOINTS + 1)
    {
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

/// 读取一份写者独占的 TOML 文档：0600、不跟随符号链接、长度有界。
///
/// 网络配置允许 root 或当前 euid 持有，这样管理员可以用 root 安装的数据包，也可以由实际
/// 运行 daemon 的账户自己维护。
fn protected(path: &Path, max: usize, code: &'static str) -> Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    // SAFETY: geteuid 只读取本进程的有效用户 ID。
    let owner = metadata.uid();
    let allowed = owner == 0 || owner == unsafe { libc::geteuid() };
    if !metadata.is_file()
        || !allowed
        || metadata.permissions().mode() & 0o777 != 0o600
        || metadata.len() > max as u64
    {
        return Err(Error::Invalid(code));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(Error::Invalid(code));
    }
    Ok(bytes)
}

/// 票据文件必须恰好是 `TICKET_LEN` 字节的 0600 普通文件，且属于当前 euid。
fn ticket_file(path: &Path) -> Result<Ticket> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    // SAFETY: geteuid 只读取本进程的有效用户 ID。
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o777 != 0o600
        || metadata.len() != TICKET_LEN as u64
    {
        return Err(Error::Invalid("UNSAFE_TICKET_FILE"));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(TICKET_LEN as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() != TICKET_LEN {
        return Err(Error::Invalid("BAD_TICKET_LENGTH"));
    }
    Ticket::decode(&bytes)
}

impl Profile {
    /// 读取并校验管理员文档。任何失败都不写文件、不建目录。
    fn load(path: &Path) -> Result<Self> {
        if !path.is_absolute() {
            return Err(Error::Invalid("BAD_ONBOARDING_PATH"));
        }
        let profile = Self::parse(&protected(
            path,
            MAX_PROFILE,
            "UNSAFE_NETWORK_PROFILE_FILE",
        )?)?;
        // 旧版文档的 `"isolated"`／`"native"` 只是部署自己的名字，不再约束地址。在 stderr
        // 留一行提示，stdout 仍是严格可解析的 JSON；只从 `load` 报告，生成器预校验自己写出
        // 的字节时不会因为一份本来就不带 `scope` 的文档而报警。
        if let Some(scope) = profile.ignored_scope {
            eprintln!(
                "PROFILE_SCOPE_IGNORED: profile declares legacy \"scope\": \"{scope}\"; \
addresses are validated by unicast shape only"
            );
        }
        Ok(profile)
    }

    /// 校验一份已经读出的文档字节，检查项与 `load` 完全相同。生成器在写盘之前用它复核
    /// 自己要写出的字节，因此不会留下校验不通过的文档。
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self> {
        let tree = bee_node::toml_config::value_tree(bytes)
            .map_err(|_| Error::Invalid("BAD_NETWORK_PROFILE"))?;
        let keys_allowed = |value: &Value, allowed: &[&str]| {
            value
                .as_object()
                .is_none_or(|object| object.keys().all(|key| allowed.contains(&key.as_str())))
        };
        if !keys_allowed(
            &tree,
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
        ) || tree
            .get("bootstrap")
            .is_some_and(|value| !keys_allowed(value, &["public", "ticket_file"]))
        {
            return Err(Error::Invalid("BAD_NETWORK_PROFILE_FIELD"));
        }
        let raw: RawProfile = bee_node::toml_config::deserialize(bytes)
            .map_err(|_| Error::Invalid("BAD_NETWORK_PROFILE"))?;
        if raw.alias.is_empty()
            || raw.alias.len() > MAX_ALIAS
            || !raw
                .alias
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        {
            return Err(Error::Invalid("BAD_NETWORK_PROFILE_ALIAS"));
        }
        let network = decode(&raw.network).ok_or(Error::Invalid("BAD_NETWORK_PROFILE_NETWORK"))?;
        if network == [0; 32] {
            return Err(Error::Invalid("BAD_NETWORK_PROFILE_NETWORK"));
        }
        if !(1..=MAX_AUTHORITIES).contains(&raw.authorities.len()) {
            return Err(Error::Invalid("BAD_NETWORK_PROFILE_AUTHORITIES"));
        }
        let mut authorities = Vec::with_capacity(raw.authorities.len());
        for value in &raw.authorities {
            let authority =
                decode(value).ok_or(Error::Invalid("BAD_NETWORK_PROFILE_AUTHORITIES"))?;
            if authority == [0; 32] || authorities.contains(&authority) {
                return Err(Error::Invalid("BAD_NETWORK_PROFILE_AUTHORITIES"));
            }
            authorities.push(authority);
        }
        let bootstrap_public =
            decode(&raw.bootstrap.public).ok_or(Error::Invalid("BAD_NETWORK_PROFILE_BOOTSTRAP"))?;
        if bootstrap_public == [0; 32] || !raw.bootstrap.ticket_file.is_absolute() {
            return Err(Error::Invalid("BAD_NETWORK_PROFILE_BOOTSTRAP"));
        }
        let (loopback_only, announce, ignored_scope) = match raw.scope.as_deref().map(str::trim) {
            // 旧版文档的 `"loopback"` 仍然描述它自己声明的约束；其它已知拼写只是部署名字。
            None | Some("") => (false, false, None),
            Some("loopback") => (true, false, None),
            Some("isolated") => (false, false, Some("isolated")),
            Some("native") => (false, false, Some("native")),
            Some(_) => return Err(Error::Invalid("BAD_NETWORK_PROFILE_SCOPE")),
        };
        let announce = raw.announce.unwrap_or(announce);
        let bind = bind_addresses(raw.bind.iter().map(String::as_str), loopback_only)
            .map_err(|_| Error::Invalid("BAD_NETWORK_PROFILE_BIND"))?;
        let endpoints = match raw.bootstrap_endpoints.as_deref() {
            None => Vec::new(),
            Some(values) => {
                if values.is_empty() || values.len() > MAX_ENDPOINTS {
                    return Err(Error::Invalid("BAD_NETWORK_PROFILE_ENDPOINTS"));
                }
                let mut resolved = Vec::new();
                for value in values {
                    resolved.extend(
                        resolve(value, loopback_only)
                            .map_err(|_| Error::Invalid("BAD_NETWORK_PROFILE_ENDPOINTS"))?,
                    );
                }
                bounded(resolved).map_err(|_| Error::Invalid("BAD_NETWORK_PROFILE_ENDPOINTS"))?
            }
        };
        // Preserve DNS names for the discovery worker; the legacy loopback scope is literal-only.
        let dht_bootstrap = match raw.dht_bootstrap.as_deref() {
            None => Vec::new(),
            Some(values) => {
                if values.is_empty() || values.len() > MAX_DHT_BOOTSTRAP {
                    return Err(Error::Invalid("BAD_NETWORK_PROFILE_DHT"));
                }
                let mut parsed = Vec::with_capacity(values.len());
                for value in values {
                    if let Ok(endpoint) = value.parse::<SocketAddrV4>() {
                        if !is_unicast_target(SocketAddr::V4(endpoint))
                            || (loopback_only && !endpoint.ip().is_loopback())
                        {
                            return Err(Error::Invalid("BAD_NETWORK_PROFILE_DHT"));
                        }
                    } else if loopback_only || !valid_dht_name(value) {
                        return Err(Error::Invalid("BAD_NETWORK_PROFILE_DHT"));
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

/// 检查并规范化调用方给出的目录：必须是当前 euid 所有的 0700 普通目录，不是符号链接。
fn checked_directory(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(Error::Invalid("BAD_ONBOARDING_PATH"));
    }
    let metadata =
        fs::symlink_metadata(path).map_err(|_| Error::Invalid("UNSAFE_STATE_DIRECTORY"))?;
    // SAFETY: geteuid 只读取本进程的有效用户 ID。
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o777 != 0o700
    {
        return Err(Error::Invalid("UNSAFE_STATE_DIRECTORY"));
    }
    fs::canonicalize(path).map_err(|_| Error::Invalid("UNSAFE_STATE_DIRECTORY"))
}

/// 校验 `--config-output` 的显式路径：书写即规范的绝对路径，文件名可用，直属目录是当前 euid
/// 所有的真实目录且无组和其他访问。
///
/// 只做检查：不创建父链、不修改目录权限，也不跟随最终目录或文件的符号链接。路径必须已经
/// 是规范写法，因此这里不回退到 `canonicalize`，不把符号链接解析成别的目录。
///
/// 目标已存在时只能是普通文件：后面的新建与改写都用 `O_NOFOLLOW` 打开，这里提前给它一个
/// 确定的错误码，不让符号链接或目录走成一次普通的 IO 失败。
fn checked_config_output(path: &Path) -> Result<()> {
    // 规范写法：`/` 开头、不以分隔符结尾，每段非空且不是 `.` 或 `..`；重复的分隔符同样
    // 留下空段，因此一并拒绝。
    let bytes = path.as_os_str().as_bytes();
    if !bytes.starts_with(b"/") || bytes.ends_with(b"/") {
        return Err(Error::Invalid("BAD_CONFIG_OUTPUT_PATH"));
    }
    for segment in bytes.split(|byte| *byte == b'/').skip(1) {
        if segment.is_empty() || segment == b"." || segment == b".." {
            return Err(Error::Invalid("BAD_CONFIG_OUTPUT_PATH"));
        }
    }
    // 文件名要能直接建立：`NAME_MAX` 是 255 字节，更长的名字只会得到一次 IO 错误。
    if path.file_name().is_none_or(|name| name.len() > 255) {
        return Err(Error::Invalid("BAD_CONFIG_OUTPUT_PATH"));
    }
    let parent = path
        .parent()
        .ok_or(Error::Invalid("BAD_CONFIG_OUTPUT_PATH"))?;
    let metadata = fs::symlink_metadata(parent)
        .map_err(|_| Error::Invalid("UNSAFE_CONFIG_OUTPUT_DIRECTORY"))?;
    // SAFETY: geteuid 只读取本进程的有效用户 ID。
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(Error::Invalid("UNSAFE_CONFIG_OUTPUT_DIRECTORY"));
    }
    match fs::symlink_metadata(path) {
        // 目标还不存在：首次创建由 `member join` 用 `O_EXCL` 完成。
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Ok(metadata) if metadata.file_type().is_file() => Ok(()),
        _ => Err(Error::Invalid("UNSAFE_CONFIG_OUTPUT_FILE")),
    }
}

/// 建立设备身份。已存在的身份文件绝不被替换，也不重新生成密钥。
pub fn init(profile: &Path, directory: &Path) -> Result<Value> {
    let network = Profile::load(profile)?.network;
    let directory = checked_directory(directory)?;
    let path = directory.join("identity");
    if fs::symlink_metadata(&path).is_ok() {
        return Err(Error::Invalid("INIT_IDENTITY_EXISTS"));
    }
    let device = identity::create(&path).map_err(|error| match error {
        Error::Io(error) if error.kind() == ErrorKind::AlreadyExists => {
            Error::Invalid("INIT_IDENTITY_EXISTS")
        }
        other => other,
    })?;
    Ok(json!({
        "event": "initialized",
        "node": hex(&device.id()),
        "public": hex(&device.public()),
        "network": hex(&network),
        "identity_file": path_text(&path),
        "next": "request a ticket for this public key, then run bee member join",
    }))
}

/// 钉住的 bootstrap 身份只来自 profile：票据文件存在时用它证明该公钥仍由 Authority 授权。
///
/// 票据文件不存在时返回 `Ok(None)`。需要可核验票据的入口自己把 `None` 判成错误：`member discovery`
/// 总是如此，`member join` 只在 profile 声明了受信的私有发现时如此。错误码与 `member join` 保持同一个。
fn pinned_bootstrap(profile: &Profile, device: &Identity) -> Result<Option<Ticket>> {
    if !profile.bootstrap_ticket.try_exists()? {
        return Ok(None);
    }
    let pinned = ticket_file(&profile.bootstrap_ticket)?;
    if pinned.claims.subject != profile.bootstrap_public || pinned.claims.revoked {
        return Err(Error::Invalid("JOIN_BOOTSTRAP_IDENTITY_MISMATCH"));
    }
    pinned.verify(profile.network, &profile.authorities, wall()?)?;
    if node_id(&pinned.claims.subject) == device.id() {
        return Err(Error::Invalid("JOIN_BOOTSTRAP_IDENTITY_MISMATCH"));
    }
    Ok(Some(pinned))
}

/// `member join` 写出成员配置的位置。
#[derive(Clone, Copy)]
enum JoinTarget<'a> {
    /// 状态目录里的 `member.toml`，旧用法不变。
    Member,
    /// 状态目录里的 `node.toml`，由 `--node-config` 选择。
    Node,
    /// `--config-output` 给出的显式路径。
    Path(&'a Path),
}

struct JoinOutput<'a> {
    target: JoinTarget<'a>,
    replace: bool,
}

/// 从既有身份、Authority 票据和管理员钉住的配置写出成员配置。
///
/// profile 声明了私有 DHT bootstrap 时，成员配置只接线到 `member discovery` 已经建立的密钥与种子：
/// 只向钉住的受信 bootstrap 查询，`announce` 取 profile 的声明。这里不证明查询成功，
/// 也不证明两端可以互通。
///
/// 每个输入都先校验完，最后才以 `O_EXCL` 建立本机配置；重复执行只会拒绝，不会覆盖或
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
fn join(
    ticket_path: &Path,
    profile: &Path,
    bootstrap: Option<&str>,
    bind: &[&str],
    // 只有 DHT 后端会把这个开关写进成员配置；没有它时该值不参与任何决定。
    #[cfg_attr(not(feature = "connectivity-dht"), allow(unused_variables))] announce: bool,
    output: JoinOutput<'_>,
    directory: &Path,
) -> Result<Value> {
    let profile = Profile::load(profile)?;
    let directory = checked_directory(directory)?;
    // 显式路径是输入的一部分：和其它输入一样先校验完，再读身份或票据。
    if let JoinTarget::Path(path) = output.target {
        checked_config_output(path)?;
    }
    if !ticket_path.is_absolute() {
        return Err(Error::Invalid("BAD_ONBOARDING_PATH"));
    }
    let identity_path = directory.join("identity");
    let device = match identity::load(&identity_path) {
        Ok(device) => device,
        Err(Error::Io(error)) if error.kind() == ErrorKind::NotFound => {
            return Err(Error::Invalid("JOIN_IDENTITY_REQUIRED"));
        }
        Err(error) => return Err(error),
    };
    let ticket = ticket_file(ticket_path)?;
    if ticket.claims.subject != device.public()
        || ticket.claims.revoked
        || ticket.claims.network != profile.network
    {
        return Err(Error::Invalid("JOIN_TICKET_MISMATCH"));
    }
    let wall = wall()?;
    ticket.verify(profile.network, &profile.authorities, wall)?;
    // bootstrap 身份只来自 profile；票据文件存在时用它证明钉住的公钥仍由 Authority 授权。
    // profile 声明了受信的私有发现时，这份钉住必须可核验，缺票据就不写出成员配置；
    // 未声明私有发现时沿用既有行为，允许票据文件缺失。
    if pinned_bootstrap(&profile, &device)?.is_none() && !profile.dht_bootstrap.is_empty() {
        return Err(Error::Invalid("JOIN_BOOTSTRAP_IDENTITY_MISMATCH"));
    }
    let binds = if bind.is_empty() {
        profile.bind.clone()
    } else {
        bind_addresses(bind.iter().copied(), profile.loopback_only)
            .map_err(|_| Error::Invalid("JOIN_BIND_ADDRESS"))?
    };
    let endpoints = match bootstrap {
        Some(text) => resolve(text, profile.loopback_only)
            .map_err(|_| Error::Invalid("JOIN_BOOTSTRAP_ADDRESS"))?,
        None if profile.endpoints.is_empty() => {
            return Err(Error::Invalid("JOIN_BOOTSTRAP_ADDRESS"));
        }
        None => profile.endpoints.clone(),
    };
    // profile 声明了私有 DHT 时，成员配置只能接线到已经建立的发现材料；这里只做只读校验，
    // 既不创建密钥或种子，也不证明向 bootstrap 的查询能够成功。
    #[cfg(feature = "connectivity-dht")]
    let dht = if profile.dht_bootstrap.is_empty() {
        None
    } else {
        let secret_file = directory.join("discovery.secret");
        DiscoverySecret::load(&secret_file, profile.network)
            .map_err(|_| Error::Invalid("JOIN_DISCOVERY_REQUIRED"))?;
        let seeds_file = directory.join("discovery.seeds");
        DiscoverySeeds::load(&seeds_file, profile.network, device.id())
            .map_err(|_| Error::Invalid("JOIN_DISCOVERY_REQUIRED"))?;
        // 公告开关来自 profile：`member join` 不替操作员打开 DHT 公告，但也不会把它写成固定值。
        // 已退役的 `allow_unverified_announce` 不再写出：公告路径自己比对 DHT 已确认的
        // WAN 元组，成员配置里留一个兼容用的死键只会让读者以为它还管着什么。
        Some(json!({
            "dht": {
                "secret_file": path_text(&secret_file),
                "seeds_file": path_text(&seeds_file),
                "bootstrap": profile.dht_bootstrap.to_vec(),
                "announce": announce || profile.announce,
            }
        }))
    };
    #[cfg(not(feature = "connectivity-dht"))]
    if !profile.dht_bootstrap.is_empty() {
        // 没有 DHT 后端时不能悄悄丢掉 profile 的私有发现声明。
        return Err(Error::Invalid("CONNECTIVITY_FEATURE_DISABLED"));
    }
    #[cfg(not(feature = "connectivity-dht"))]
    let dht: Option<Value> = None;
    let config_path = match output.target {
        JoinTarget::Member => directory.join("member.toml"),
        JoinTarget::Node => directory.join("node.toml"),
        JoinTarget::Path(path) => path.to_path_buf(),
    };
    let existing = fs::symlink_metadata(&config_path).is_ok();
    if existing && !output.replace {
        return Err(Error::Invalid("JOIN_CONFIG_EXISTS"));
    }
    // 首次启动要在这里建立状态；既有状态的目录只做只读检查，不补建任何文件。
    let state = directory.join("state");
    match fs::symlink_metadata(&state) {
        Ok(metadata) => {
            // SAFETY: geteuid 只读取本进程的有效用户 ID。
            if !metadata.is_dir()
                || metadata.file_type().is_symlink()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.permissions().mode() & 0o077 != 0
            {
                return Err(Error::Invalid("UNSAFE_STATE_DIRECTORY"));
            }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            DirBuilder::new().mode(0o700).create(&state)?;
        }
        Err(error) => return Err(error.into()),
    }
    let member = member_document(
        &profile,
        &identity_path,
        ticket_path,
        &state,
        &binds,
        &endpoints,
        dht,
    );
    if output.replace && existing {
        replace_config_file(&config_path, &Value::Object(member))?;
    } else {
        write_config(&config_path, &Value::Object(member))?;
    }
    Ok(json!({
        "event": "joined",
        "node": hex(&device.id()),
        "network": hex(&profile.network),
        "member_config": path_text(&config_path),
        "bootstraps": endpoints.iter().map(SocketAddr::to_string).collect::<Vec<_>>(),
        "first_start": "start the member with the reported member_config path; join does not change service configuration",
    }))
}

/// 建立受信节点私有的 DHT 发现材料：一份 100 字节密钥记录和一份只含钉住 bootstrap 的种子列表。
///
/// 成员只向 profile 钉住的受信 bootstrap 查询；公告是操作员的显式选择，`--announce` 或
/// profile 里的 `announce = true` 任一为真就允许公告，否则保持关闭。公告之后仍要由成员
/// 自己的公告路径比对 DHT 已确认的 WAN 元组。这一步只建立发现材料与 `member join` 的配置接线，
/// 不证明查询成功，也不证明两端可以互通。
///
/// 失败时撤销本次创建的密钥；外部导入源和已有密钥从不删除。
#[cfg(feature = "connectivity")]
pub fn discovery(
    profile: &Path,
    directory: &Path,
    announce: bool,
    import: Option<&Path>,
) -> Result<Value> {
    let profile = Profile::load(profile)?;
    let directory = checked_directory(directory)?;
    let identity_path = directory.join("identity");
    let device = match identity::load(&identity_path) {
        Ok(device) => device,
        Err(Error::Io(error)) if error.kind() == ErrorKind::NotFound => {
            return Err(Error::Invalid("DISCOVERY_IDENTITY_REQUIRED"));
        }
        Err(error) => return Err(error),
    };
    if profile.dht_bootstrap.is_empty() {
        return Err(Error::Invalid("DISCOVERY_PROFILE_REQUIRED"));
    }
    // 种子只收录一个身份可核验的受信 bootstrap：票据缺失或与 profile 不符都不建立材料。
    let ticket = pinned_bootstrap(&profile, &device)?
        .ok_or(Error::Invalid("DISCOVERY_BOOTSTRAP_IDENTITY_MISMATCH"))?;
    let secret_file = directory.join("discovery.secret");
    let seeds_file = directory.join("discovery.seeds");
    let created = if let Some(import) = import {
        let source = DiscoverySecret::load(import, profile.network)?;
        if import == secret_file {
            false
        } else {
            source
                .copy_to(&secret_file)
                .map_err(discovery_secret_error)?;
            true
        }
    } else {
        drop(
            DiscoverySecret::create(&secret_file, profile.network)
                .map_err(discovery_secret_error)?,
        );
        true
    };
    if let Err(error) = DiscoverySeeds::create(&seeds_file, profile.network, device.id(), &[ticket])
    {
        if created {
            fs::remove_file(&secret_file)?;
            File::open(&directory)?.sync_all()?;
        }
        return Err(match error {
            Error::Io(error) if error.kind() == ErrorKind::AlreadyExists => {
                Error::Invalid("DISCOVERY_SEEDS_EXISTS")
            }
            other => other,
        });
    }
    // 只报告路径和网络，密钥字节从不出现在输出里。
    Ok(json!({
        "event": "discovery_ready",
        "network": hex(&profile.network),
        "secret_file": path_text(&secret_file),
        "seeds_file": path_text(&seeds_file),
        "bootstrap": profile.dht_bootstrap.to_vec(),
        "announce": announce || profile.announce,
    }))
}

#[cfg(feature = "connectivity")]
fn discovery_secret_error(error: Error) -> Error {
    match error {
        Error::Io(error) if error.kind() == ErrorKind::AlreadyExists => {
            Error::Invalid("DISCOVERY_SECRET_EXISTS")
        }
        other => other,
    }
}

/// 未启用 `connectivity` 时没有可用的发现材料实现，入口直接拒绝而不是假装成功。
#[cfg(not(feature = "connectivity"))]
pub fn discovery(
    _profile: &Path,
    _directory: &Path,
    _announce: bool,
    _import: Option<&Path>,
) -> Result<Value> {
    Err(Error::Invalid("CONNECTIVITY_FEATURE_DISABLED"))
}

/// `discovery [--announce] <profile> <state-dir>`：可选开关只表达公告意愿，不改其它检查。
pub fn discovery_arguments(args: &[String]) -> Result<Value> {
    let mut announce = false;
    let mut secret = None;
    let mut index = 0;
    while index < args.len() && args[index].starts_with("--") {
        match args[index].as_str() {
            "--announce" if !announce => {
                announce = true;
                index += 1;
            }
            "--secret" | "--import-secret" if secret.is_none() && index + 1 < args.len() => {
                secret = Some(Path::new(&args[index + 1]));
                index += 2;
            }
            _ => return Err(Error::Invalid("BAD_ONBOARDING_ARGUMENTS")),
        }
    }
    match &args[index..] {
        [profile, directory] => {
            discovery(Path::new(profile), Path::new(directory), announce, secret)
        }
        _ => Err(Error::Invalid("BAD_ONBOARDING_ARGUMENTS")),
    }
}

fn member_bytes(member: &Value) -> Result<Vec<u8>> {
    let bad = || Error::Invalid("JOIN_CONFIG_INVALID");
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
        let comment = if key == first {
            format!(
                "Bee 成员配置；请以 0600 权限保护此文件。\n此文件仅供本节点使用，不随治理在网络内同步。\n{comment}"
            )
        } else {
            comment.to_owned()
        };
        bee_node::toml_config::comment_field(doc.as_table_mut(), key, &comment)
            .map_err(|_| bad())?;
    }
    for bootstrap in doc["bootstraps"]
        .as_array_of_tables_mut()
        .ok_or_else(bad)?
        .iter_mut()
    {
        bee_node::toml_config::comment_section(bootstrap, "受信的引导节点。 ");
        bee_node::toml_config::comment_field(bootstrap, "ticket_file", "引导节点的票据路径。")
            .map_err(|_| bad())?;
        bee_node::toml_config::comment_field(bootstrap, "endpoints", "引导节点的候选地址。")
            .map_err(|_| bad())?;
    }
    if let Some(connectivity) = doc
        .get_mut("connectivity")
        .and_then(toml_edit::Item::as_table_mut)
    {
        bee_node::toml_config::comment_section(connectivity, "成员自动发现配置。");
        let dht = connectivity["dht"].as_table_mut().ok_or_else(bad)?;
        bee_node::toml_config::comment_section(dht, "私有 DHT 发现与公告配置。");
        for (key, comment) in [
            ("secret_file", "私有发现密钥文件的绝对路径。"),
            ("seeds_file", "受信发现种子文件的绝对路径。"),
            ("bootstrap", "受信 DHT 引导节点地址列表。"),
            ("announce", "是否允许公告本成员。"),
        ] {
            bee_node::toml_config::comment_field(dht, key, comment).map_err(|_| bad())?;
        }
    }
    let bytes = doc.to_string().into_bytes();
    if bytes.len() > MAX_MEMBER_CONFIG
        || bee_node::toml_config::value_tree(&bytes).map_err(|_| bad())? != *member
    {
        return Err(bad());
    }
    Ok(bytes)
}

/// 新成员配置只建立一次：`O_EXCL`、0600、不跟随符号链接，并且内容与目录一起落盘。
fn write_config(path: &Path, member: &Value) -> Result<()> {
    let bytes = member_bytes(member)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| match error.kind() {
            ErrorKind::AlreadyExists => Error::Invalid("JOIN_CONFIG_EXISTS"),
            _ => Error::from(error),
        })?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    File::open(
        path.parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?
    .sync_all()?;
    Ok(())
}

/// 首次 `member join` 与显式改写的唯一构造点：两条路径写出同一份字段和取值。
///
/// `initialize` 仍写 `true`：恢复与否由 `service/.first-start` 决定，不由这份文档里的开关决定。
fn member_document(
    profile: &Profile,
    identity_path: &Path,
    ticket_path: &Path,
    state: &Path,
    binds: &[String],
    endpoints: &[SocketAddr],
    dht: Option<Value>,
) -> Map<String, Value> {
    let mut member = Map::new();
    member.insert("alias".into(), json!(profile.alias));
    member.insert("identity_file".into(), json!(path_text(identity_path)));
    member.insert("ticket_file".into(), json!(path_text(ticket_path)));
    member.insert(
        "roots".into(),
        json!(
            profile
                .authorities
                .iter()
                .map(|authority| hex(authority))
                .collect::<Vec<_>>()
        ),
    );
    member.insert("state_dir".into(), json!(path_text(state)));
    member.insert("bind".into(), json!(binds));
    member.insert(
        "bootstraps".into(),
        json!([{
            "ticket_file": path_text(&profile.bootstrap_ticket),
            "endpoints": endpoints.iter().map(SocketAddr::to_string).collect::<Vec<_>>(),
        }]),
    );
    if let Some(dht) = dht {
        member.insert("connectivity".into(), dht);
    }
    member.insert("initialize".into(), json!(true));
    member.insert("control_socket".into(), json!(CONTROL_SOCKET));
    member
}

/// 显式改写既有本机配置：旧文档先备份成同目录的 `<name>.previous`，新文档在
/// 同目录里新建、`fsync` 后 `rename` 覆盖，最后 `fsync` 目录。
///
/// 同一目录内的 `rename` 是原子的：读者要么看到旧文档，要么看到完整的新文档。备份名在
/// 原文件名后追加 `.previous`，不用 `with_extension`：显式路径的文件名可以不是 `.toml`，
/// 换扩展名会让 `a.txt` 和 `a.toml` 抢同一份备份。备份用 `create_new`，更早的备份存在时
/// 整个命令拒绝，不会覆盖上一份证据。`state/`、`identity`、票据与发现材料都不在这里触碰。
///
/// 失败时是否删掉本次备份取决于替换是否已经生效：`rename` 生效后旧文档就不在了，备份是
/// 唯一的回滚依据，因此即使后面的目录 `fsync` 失败也必须保留它；只有替换尚未生效时才清理。
fn replace_config_file(path: &Path, member: &Value) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut previous_name = path
        .file_name()
        .ok_or(Error::Invalid("BAD_ONBOARDING_PATH"))?
        .to_os_string();
    previous_name.push(".previous");
    let previous = path.with_file_name(previous_name);
    let bytes = member_bytes(member)?;
    let mut backup = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&previous)
        .map_err(|error| match error.kind() {
            ErrorKind::AlreadyExists => Error::Invalid("JOIN_CONFIG_EXISTS"),
            _ => Error::from(error),
        })?;
    // 替换是否已生效单独记录：它决定失败时能否清理备份，而闭包内部的 `?` 只携带错误。
    let mut committed = false;
    let replaced = (|| {
        let old = protected(path, MAX_MEMBER_CONFIG, "JOIN_CONFIG_REQUIRED")?;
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
        let mut renamed = false;
        let result = (|| {
            file.write_all(&bytes)?;
            file.sync_all()?;
            std::fs::rename(&temporary, path)?;
            renamed = true;
            File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if !renamed {
            let _ = std::fs::remove_file(&temporary);
        }
        committed = renamed;
        result
    })();
    match replaced {
        // 替换尚未生效：旧文档仍原样在位，不留下一个只为失败运行存在的备份。
        Err(error) if !committed => {
            let _ = std::fs::remove_file(&previous);
            Err(error)
        }
        // 替换已生效而后续目录 `fsync` 失败：旧文档已被覆盖，保留备份作为唯一回滚依据。
        Err(error) => {
            eprintln!("JOIN_CONFIG_PREVIOUS_KEPT: directory sync failed after replace");
            Err(error)
        }
        Ok(()) => Ok(()),
    }
}

/// 解析 `member join` 自己的选项，顺序与帮助文本一致：`--ticket`、`--network`、可选 `--bootstrap`、
/// 1～4 个 `--bind`（可整体省略）、可选 `--announce`、`--replace-config`，然后是互斥的
/// `--node-config` 或 `--config-output PATH`，最后是状态目录。
/// 缺失、重复的地址、多余或顺序错全部拒绝。
pub fn join_arguments(args: &[String]) -> Result<Value> {
    if args.first().is_some_and(|arg| arg == "--package") {
        return package::join_arguments(args);
    }
    let (ticket, rest) = option(args, "--ticket")?;
    let (profile, rest) = option(rest, "--network")?;
    let (bootstrap, rest) = optional(rest, "--bootstrap")?;
    let mut rest = rest;
    let mut binds = Vec::new();
    while let [flag, value, tail @ ..] = rest {
        if flag != "--bind" {
            break;
        }
        if binds.len() == MAX_BIND {
            return Err(Error::Invalid("JOIN_BIND_ADDRESS"));
        }
        binds.push(value.as_str());
        rest = tail;
    }
    let (rest, announce) = switch(rest, "--announce");
    let (rest, replace) = switch(rest, "--replace-config");
    // `--node-config` 是裸开关，`--config-output` 带一个值；两者同时出现时拒绝，不静默
    // 选定其中一个。写在对方位置上的选项会落到尾部的形状检查或路径校验里失败。
    let (rest, node_config) = switch(rest, "--node-config");
    let (config_output, rest) = optional(rest, "--config-output")?;
    if node_config && config_output.is_some() {
        return Err(Error::Invalid("BAD_ONBOARDING_ARGUMENTS"));
    }
    let [directory] = rest else {
        return Err(Error::Invalid("BAD_ONBOARDING_ARGUMENTS"));
    };
    let target = match config_output {
        Some(path) => JoinTarget::Path(Path::new(path)),
        None if node_config => JoinTarget::Node,
        None => JoinTarget::Member,
    };
    join(
        Path::new(ticket),
        Path::new(profile),
        bootstrap,
        &binds,
        announce,
        JoinOutput { target, replace },
        Path::new(directory),
    )
}

/// 裸开关只允许出现在它的固定位置；重复或错位都会落到尾部的形状检查里。
fn switch<'a>(args: &'a [String], flag: &str) -> (&'a [String], bool) {
    match args {
        [first, rest @ ..] if first == flag => (rest, true),
        _ => (args, false),
    }
}

fn option<'a>(args: &'a [String], name: &str) -> Result<(&'a str, &'a [String])> {
    match args {
        [flag, value, rest @ ..] if flag.as_str() == name => Ok((value, rest)),
        _ => Err(Error::Invalid("BAD_ONBOARDING_ARGUMENTS")),
    }
}

fn optional<'a>(args: &'a [String], name: &str) -> Result<(Option<&'a str>, &'a [String])> {
    match args {
        [flag, value, rest @ ..] if flag.as_str() == name => Ok((Some(value), rest)),
        _ => Ok((None, args)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_entries_validate_addresses_and_interface_names() {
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
            "01".repeat(32),
            "02".repeat(32),
            "03".repeat(32),
        );
        let profile = Profile::parse(source.as_bytes()).unwrap();
        let member = Value::Object(member_document(
            &profile,
            Path::new("/identity"),
            Path::new("/ticket"),
            Path::new("/state"),
            &profile.bind,
            &["127.0.0.1:47818".parse().unwrap()],
            None,
        ));
        let bytes = member_bytes(&member).unwrap();
        let parsed = bee_node::toml_config::value_tree(&bytes).unwrap();
        assert_eq!(parsed["alias"], "lab-home");
        assert_eq!(parsed["bind"], json!(["eno1:47817"]));
        let default_profile =
            Profile::parse(source.split_once('\n').unwrap().1.as_bytes()).unwrap();
        assert_eq!(default_profile.alias, "bee");
    }
}
