//! 固定入口 `bee init` / `bee join`：设备身份与成员配置的首次建立。
//!
//! 管理员维护的网络配置钉住 Authority 与 bootstrap 身份。这两个入口只读取该文档、设备身份
//! 和一张 Authority 签发的票据，写出身份与成员配置；不建立成员连接或 TUN。profile 里的域名
//! 候选地址会触发一次有界的系统解析，解析结果只作候选地址，对端身份仍由 profile 钉住，
//! 不从票据参数或 DNS 结果推断。
use mesh_core::{
    Error, Result,
    identity::{Identity, node_id},
    membership::{TICKET_LEN, Ticket},
};
#[cfg(feature = "connectivity")]
use mesh_lab::connectivity::{DiscoverySecret, DiscoverySeeds};
use mesh_lab::{NetScope, identity};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    net::{IpAddr, SocketAddr, SocketAddrV4, ToSocketAddrs},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

/// 管理员文档的保护上限；未知字段和超长内容一律拒绝。
const MAX_PROFILE: usize = 8 * 1024;
/// 与成员配置的 `MAX_BIND_ADDRESSES` 一致。
const MAX_BIND: usize = 2;
/// 与成员配置的 `MAX_NEIGHBOR_ENDPOINTS` 一致。
const MAX_ENDPOINTS: usize = 2;
/// 与 `Ticket::verify` 接受的 Authority 集合上限一致。
const MAX_AUTHORITIES: usize = 4;
const MAX_ALIAS: usize = 128;
/// profile 可以为私有 DHT 钉住的最多受信 bootstrap 地址数，与成员配置的 `dht.bootstrap` 一致。
const MAX_DHT_BOOTSTRAP: usize = 4;
/// 由 `packaging/systemd/bee.service` 的 `RuntimeDirectory=bee` 提供的固定路径。
const CONTROL_SOCKET: &str = "/run/bee/member.sock";
/// 成员配置读取与备份的上限；超过即拒绝，不把整份文件读进内存。
const MAX_MEMBER_CONFIG: usize = 64 * 1024;

/// 管理员文档。`deny_unknown_fields` 让拼错或扩展的字段直接失败，不回落到默认值。
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfile {
    alias: String,
    network: String,
    authorities: Vec<String>,
    bootstrap: RawBootstrap,
    bind: Vec<String>,
    scope: String,
    bootstrap_endpoints: Option<Vec<String>>,
    dht_bootstrap: Option<Vec<String>>,
}

/// bootstrap 只来自管理员钉住的这份声明：公钥和它对应的票据文件。
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBootstrap {
    public: String,
    ticket_file: PathBuf,
}

/// 已校验的网络配置。所有值都来自管理员文档，命令行的 `--bootstrap` 只替换候选地址。
pub(crate) struct Profile {
    network: [u8; 32],
    authorities: Vec<[u8; 32]>,
    bootstrap_public: [u8; 32],
    bootstrap_ticket: PathBuf,
    bind: Vec<SocketAddr>,
    scope: NetScope,
    scope_name: &'static str,
    endpoints: Vec<SocketAddr>,
    dht_bootstrap: Vec<SocketAddrV4>,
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

/// 只接受字面地址：单播、非 unspecified、端口非零，并且落在管理员声明的 scope 内。
fn scoped(address: SocketAddr, scope: NetScope) -> std::result::Result<SocketAddr, ()> {
    let ip = address.ip();
    if address.port() == 0 || ip.is_unspecified() || ip.is_multicast() || !scope.permits_address(ip)
    {
        return Err(());
    }
    Ok(address)
}

fn address(text: &str, scope: NetScope) -> std::result::Result<SocketAddr, ()> {
    let address = text.parse::<SocketAddr>().map_err(|_| ())?;
    scoped(address, scope)
}

/// `--bootstrap` 与 `bootstrap_endpoints` 的共用入口：字面地址只做策略校验，只有真正的域名
/// 才进入一次有界解析。DNS 只提供候选地址，对端身份仍由 profile 钉住的公钥决定。
fn resolve(text: &str, scope: NetScope) -> std::result::Result<Vec<SocketAddr>, ()> {
    match text.parse::<SocketAddr>() {
        Ok(address) => Ok(vec![scoped(address, scope)?]),
        Err(_) => resolve_name(text, scope),
    }
}

fn resolve_name(text: &str, scope: NetScope) -> std::result::Result<Vec<SocketAddr>, ()> {
    let mut endpoints = Vec::new();
    for candidate in text
        .to_socket_addrs()
        .map_err(|_| ())?
        .take(MAX_ENDPOINTS + 1)
    {
        endpoints.push(scoped(candidate, scope)?);
    }
    bounded(endpoints)
}

/// 每个 bootstrap 的候选地址恰好 1..=2 个且互不重复，不接受其它数量。
fn bounded(mut endpoints: Vec<SocketAddr>) -> std::result::Result<Vec<SocketAddr>, ()> {
    endpoints.sort_unstable();
    endpoints.dedup();
    if endpoints.is_empty() || endpoints.len() > MAX_ENDPOINTS {
        return Err(());
    }
    Ok(endpoints)
}

/// 读取一份写者独占的 JSON 文档：0600、不跟随符号链接、长度有界。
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
        Self::parse(&protected(
            path,
            MAX_PROFILE,
            "UNSAFE_NETWORK_PROFILE_FILE",
        )?)
    }

    /// 校验一份已经读出的文档字节，检查项与 `load` 完全相同。生成器在写盘之前用它复核
    /// 自己要写出的字节，因此不会留下校验不通过的文档。
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self> {
        let raw: RawProfile = serde_json::from_slice(bytes).map_err(|error| {
            // 派生里的 `deny_unknown_fields` 用固定的前缀报告多出来的字段。
            if error.to_string().starts_with("unknown field") {
                Error::Invalid("BAD_NETWORK_PROFILE_FIELD")
            } else {
                Error::Invalid("BAD_NETWORK_PROFILE")
            }
        })?;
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
        let (scope, scope_name) = match raw.scope.as_str() {
            "loopback" => (NetScope::LoopbackLab, "loopback"),
            "isolated" => (NetScope::IsolatedLab, "isolated"),
            _ => return Err(Error::Invalid("BAD_NETWORK_PROFILE_SCOPE")),
        };
        if !(1..=MAX_BIND).contains(&raw.bind.len()) {
            return Err(Error::Invalid("BAD_NETWORK_PROFILE_BIND"));
        }
        let bind = raw
            .bind
            .iter()
            .map(|value| {
                address(value, scope).map_err(|_| Error::Invalid("BAD_NETWORK_PROFILE_BIND"))
            })
            .collect::<Result<Vec<_>>>()?;
        let endpoints = match raw.bootstrap_endpoints.as_deref() {
            None => Vec::new(),
            Some(values) => {
                if values.is_empty() || values.len() > MAX_ENDPOINTS {
                    return Err(Error::Invalid("BAD_NETWORK_PROFILE_ENDPOINTS"));
                }
                let mut resolved = Vec::new();
                for value in values {
                    resolved.extend(
                        resolve(value, scope)
                            .map_err(|_| Error::Invalid("BAD_NETWORK_PROFILE_ENDPOINTS"))?,
                    );
                }
                bounded(resolved).map_err(|_| Error::Invalid("BAD_NETWORK_PROFILE_ENDPOINTS"))?
            }
        };
        // 私有 DHT 只向这里钉住的受信 bootstrap 查询：每项必须是落在这个 scope 内、端口非零的
        // 字面 IPv4。域名和 IPv6 一律拒绝，配置里不会出现需要解析或绕过 scope 的地址。
        let dht_bootstrap = match raw.dht_bootstrap.as_deref() {
            None => Vec::new(),
            Some(values) => {
                if values.is_empty() || values.len() > MAX_DHT_BOOTSTRAP {
                    return Err(Error::Invalid("BAD_NETWORK_PROFILE_DHT"));
                }
                let mut parsed = Vec::with_capacity(values.len());
                for value in values {
                    let endpoint = value
                        .parse::<SocketAddrV4>()
                        .map_err(|_| Error::Invalid("BAD_NETWORK_PROFILE_DHT"))?;
                    if endpoint.port() == 0 || !scope.permits_address(IpAddr::V4(*endpoint.ip())) {
                        return Err(Error::Invalid("BAD_NETWORK_PROFILE_DHT"));
                    }
                    parsed.push(endpoint);
                }
                parsed
            }
        };
        Ok(Self {
            network,
            authorities,
            bootstrap_public,
            bootstrap_ticket: raw.bootstrap.ticket_file,
            bind,
            scope,
            scope_name,
            endpoints,
            dht_bootstrap,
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
        "next": "request a ticket for this public key, then run bee join",
    }))
}

/// 钉住的 bootstrap 身份只来自 profile：票据文件存在时用它证明该公钥仍由 Authority 授权。
///
/// 票据文件不存在时返回 `Ok(None)`。需要可核验票据的入口自己把 `None` 判成错误：`discovery`
/// 总是如此，`join` 只在 profile 声明了受信的私有发现时如此。错误码与 `join` 保持同一个。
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

/// 从既有身份、Authority 票据和管理员钉住的配置写出成员配置。
///
/// profile 声明了私有 DHT bootstrap 时，成员配置只接线到 `discovery` 已经建立的密钥与种子：
/// 只向钉住的受信 bootstrap 查询，`announce` 恒为 false，不访问公开 DHT。这里不证明查询成功，
/// 也不证明两端可以互通。
///
/// 每个输入都先校验完，最后才以 `O_EXCL` 建立 `member.json`；重复执行只会拒绝，不会覆盖或
/// 重建任何既有状态。
///
/// `replace_config` 是操作员改变监听地址或固定 bootstrap 的唯一入口：它先备份旧文档，再原子
/// 替换；其余检查与首次 join 一字不变，`state/`、身份、票据与发现材料都不被触碰。
pub fn join(
    ticket_path: &Path,
    profile: &Path,
    bootstrap: Option<&str>,
    bind: Option<&str>,
    replace_config: bool,
    directory: &Path,
) -> Result<Value> {
    let profile = Profile::load(profile)?;
    let directory = checked_directory(directory)?;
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
    let binds = match bind {
        Some(text) => {
            vec![address(text, profile.scope).map_err(|_| Error::Invalid("JOIN_BIND_ADDRESS"))?]
        }
        None => profile.bind.clone(),
    };
    let endpoints = match bootstrap {
        Some(text) => {
            resolve(text, profile.scope).map_err(|_| Error::Invalid("JOIN_BOOTSTRAP_ADDRESS"))?
        }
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
        // `announce` 恒为 false：成员只查询钉住的受信 bootstrap，不向公开 DHT 公告自己。
        Some(json!({
            "dht": {
                "secret_file": path_text(&secret_file),
                "seeds_file": path_text(&seeds_file),
                "bootstrap": profile
                    .dht_bootstrap
                    .iter()
                    .map(SocketAddrV4::to_string)
                    .collect::<Vec<_>>(),
                "announce": false,
                "allow_unverified_announce": false,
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
    let config_path = directory.join("member.json");
    let existing = fs::symlink_metadata(&config_path).is_ok();
    if existing && !replace_config {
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
    if replace_config && existing {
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
        "first_start": "run bee.service once to create state; later starts restore only",
        "public_deployment_allowed": false,
    }))
}

/// 建立受信节点私有的 DHT 发现材料：一份 100 字节密钥记录和一份只含钉住 bootstrap 的种子列表。
///
/// 成员只向 profile 钉住的受信 bootstrap 查询，配置里不存在公开 DHT 入口，`announce` 恒为
/// false。这一步只建立发现材料与 `join` 的配置接线，不证明查询成功，也不证明两端可以互通。
///
/// 两个文件分开建立：密钥成功而种子失败时不回滚，状态目录可能只含其中一个文件；重试会因
/// 存在性检查被拒绝，需要操作员核验后手工处理。
#[cfg(feature = "connectivity")]
pub fn discovery(profile: &Path, directory: &Path) -> Result<Value> {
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
    DiscoverySecret::create(&secret_file, profile.network).map_err(|error| match error {
        Error::Io(error) if error.kind() == ErrorKind::AlreadyExists => {
            Error::Invalid("DISCOVERY_SECRET_EXISTS")
        }
        other => other,
    })?;
    DiscoverySeeds::create(&seeds_file, profile.network, device.id(), &[ticket]).map_err(
        |error| match error {
            Error::Io(error) if error.kind() == ErrorKind::AlreadyExists => {
                Error::Invalid("DISCOVERY_SEEDS_EXISTS")
            }
            other => other,
        },
    )?;
    // 只报告路径和网络，密钥字节从不出现在输出里。
    Ok(json!({
        "event": "discovery_ready",
        "network": hex(&profile.network),
        "secret_file": path_text(&secret_file),
        "seeds_file": path_text(&seeds_file),
        "bootstrap": profile
            .dht_bootstrap
            .iter()
            .map(SocketAddrV4::to_string)
            .collect::<Vec<_>>(),
        "public_dht": false,
        "announce": false,
    }))
}

/// 未启用 `connectivity` 时没有可用的发现材料实现，入口直接拒绝而不是假装成功。
#[cfg(not(feature = "connectivity"))]
pub fn discovery(_profile: &Path, _directory: &Path) -> Result<Value> {
    Err(Error::Invalid("CONNECTIVITY_FEATURE_DISABLED"))
}

/// 新成员配置只建立一次：`O_EXCL`、0600、不跟随符号链接，并且内容与目录一起落盘。
fn write_config(path: &Path, member: &Value) -> Result<()> {
    let bytes = serde_json::to_vec(member).map_err(|_| Error::Invalid("JOIN_CONFIG_INVALID"))?;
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

/// 首次 `join` 与显式改写的唯一构造点：两条路径写出同一份字段和取值。
///
/// `initialize` 仍写 `true`：恢复与否由 `service/.first-start` 决定，不由这份文档里的开关决定。
fn member_document(
    profile: &Profile,
    identity_path: &Path,
    ticket_path: &Path,
    state: &Path,
    binds: &[SocketAddr],
    endpoints: &[SocketAddr],
    dht: Option<Value>,
) -> Map<String, Value> {
    let mut member = Map::new();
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
    member.insert(
        "bind".into(),
        json!(binds.iter().map(SocketAddr::to_string).collect::<Vec<_>>()),
    );
    member.insert("scope".into(), json!(profile.scope_name));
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

/// 显式改写既有 `member.json`：旧文档先备份成同目录的 `member.json.previous`，新文档在
/// 同目录里新建、`fsync` 后 `rename` 覆盖，最后 `fsync` 目录。
///
/// 同一目录内的 `rename` 是原子的：读者要么看到旧文档，要么看到完整的新文档。备份用
/// `create_new`，更早的备份存在时整个命令拒绝，不会覆盖上一份证据。`state/`、`identity`、
/// 票据与发现材料都不在这里触碰。
///
/// 失败时是否删掉本次备份取决于替换是否已经生效：`rename` 生效后旧文档就不在了，备份是
/// 唯一的回滚依据，因此即使后面的目录 `fsync` 失败也必须保留它；只有替换尚未生效时才清理。
fn replace_config_file(path: &Path, member: &Value) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let previous = path.with_file_name("member.json.previous");
    let bytes = serde_json::to_vec(member).map_err(|_| Error::Invalid("JOIN_CONFIG_INVALID"))?;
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
            u64::from_be_bytes(mesh_core::random::<8>()?)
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

/// 解析 `join` 自己的选项，顺序与帮助文本一致：`--ticket`、`--network`、可选 `--bootstrap`、
/// `--bind` 和裸开关 `--replace-config`，最后是状态目录。缺失、重复、多余或顺序错全部拒绝。
pub fn join_arguments(args: &[String]) -> Result<Value> {
    let (ticket, rest) = option(args, "--ticket")?;
    let (profile, rest) = option(rest, "--network")?;
    let (bootstrap, rest) = optional(rest, "--bootstrap")?;
    let (bind, rest) = optional(rest, "--bind")?;
    let (rest, replace_config) = replace(rest);
    let [directory] = rest else {
        return Err(Error::Invalid("BAD_ONBOARDING_ARGUMENTS"));
    };
    join(
        Path::new(ticket),
        Path::new(profile),
        bootstrap,
        bind,
        replace_config,
        Path::new(directory),
    )
}

/// 裸开关，只允许出现在最后一个选项位置；重复或错位都会落到尾部的形状检查里。
fn replace(args: &[String]) -> (&[String], bool) {
    match args {
        [flag, rest @ ..] if flag == "--replace-config" => (rest, true),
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
