//! 本机实例注册表，供节点工具和 Apiary 本机管理端共用。
use crate::protected;
use bee_core::membership::{TICKET_LEN, Ticket};
use serde::Deserialize;
use std::{
    collections::HashMap,
    io,
    path::{Path, PathBuf},
};
#[cfg(unix)]
use std::{
    fs::{self, OpenOptions},
    io::Read,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
};

const MAX_CONFIG: usize = 64 * 1024;

/// One validated local member and the socket paths from its member configuration.
#[derive(Debug, Clone)]
pub struct Network {
    pub instance: String,
    pub name: String,
    pub network: String,
    pub member_config: PathBuf,
    pub enabled: bool,
    pub is_default: bool,
    pub signer_file: Option<PathBuf>,
    pub member_socket: PathBuf,
    pub admin_socket: Option<PathBuf>,
    pub admin_public_key: Option<[u8; 32]>,
}

/// An individual registry entry that could not safely be loaded.
#[derive(Debug)]
pub struct EntryError {
    pub path: PathBuf,
    pub message: String,
}

/// 普通客户端可读取的公开注册信息。
#[derive(Debug, Clone)]
pub struct PublicNetwork {
    pub instance: String,
    pub name: String,
    pub network: String,
    pub enabled: bool,
    pub is_default: bool,
    pub member_socket: Option<PathBuf>,
    pub signer_file: Option<PathBuf>,
    pub admin_socket: Option<PathBuf>,
    pub admin_public_key: Option<[u8; 32]>,
}

/// Valid entries and per-entry failures from one scan.
#[derive(Debug)]
pub struct Registry<T = Network> {
    pub networks: Vec<T>,
    pub errors: Vec<EntryError>,
}

impl<T> Default for Registry<T> {
    fn default() -> Self {
        Self {
            networks: Vec::new(),
            errors: Vec::new(),
        }
    }
}

/// 注册项用于选择和重复网络检查的属性。
pub trait Registration {
    fn instance(&self) -> &str;
    fn network(&self) -> &str;
    fn enabled(&self) -> bool;
    fn is_default(&self) -> bool;
    fn disable(&mut self);
}

macro_rules! registration {
    ($type:ty) => {
        impl Registration for $type {
            fn instance(&self) -> &str {
                &self.instance
            }
            fn network(&self) -> &str {
                &self.network
            }
            fn enabled(&self) -> bool {
                self.enabled
            }
            fn is_default(&self) -> bool {
                self.is_default
            }
            fn disable(&mut self) {
                self.enabled = false;
            }
        }
    };
}
registration!(Network);
registration!(PublicNetwork);
registration!(RawNetwork);

/// 同一次选择得到的成员信息，或本机材料不可用时的公开只读入口。
pub enum DiagnosticTarget {
    Member(Box<Network>),
    Runtime {
        socket: PathBuf,
        network: String,
        reason: io::Error,
    },
}

pub fn diagnostic_target(instance: Option<&Instance>) -> Result<DiagnosticTarget, SelectionError> {
    let directory = directory();
    let entries = load_with(&directory, parse_raw).map_err(|e| SelectionError::Registry(directory, e))?;
    let entry = entries.select(instance)?;
    match verify_member(entry.clone()) {
        Ok(network) => Ok(DiagnosticTarget::Member(Box::new(network))),
        Err(reason) => match &entry.member_socket {
            Some(socket) if reason.kind() == io::ErrorKind::PermissionDenied => Ok(DiagnosticTarget::Runtime {
                network: entry.network.clone(),
                socket: socket.clone(),
                reason,
            }),
            _ => Err(SelectionError::InvalidEntry(
                entry.member_config.clone(),
                reason.to_string(),
            )),
        },
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNetwork {
    #[serde(default)]
    signer_file: Option<PathBuf>,
    instance: String,
    name: String,
    network: String,
    member_config: PathBuf,
    #[serde(default)]
    member_socket: Option<PathBuf>,
    #[serde(default)]
    admin_socket: Option<PathBuf>,
    #[serde(default)]
    admin_public_key: Option<String>,
    #[serde(default = "enabled")]
    enabled: bool,
    #[serde(default, rename = "default")]
    is_default: bool,
}

fn enabled() -> bool {
    true
}

/// Instance names are safe systemd/file components, with no escaping required.
pub fn valid_instance(instance: &str) -> bool {
    let bytes = instance.as_bytes();
    (1..=32).contains(&bytes.len())
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

#[cfg(target_os = "linux")]
pub const DIRECTORY: &str = "/etc/bee/networks.d";

/// 实例注册表目录。Windows 使用受保护的 ProgramData 公共只读目录。
pub fn directory() -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        PathBuf::from(DIRECTORY)
    }
    #[cfg(windows)]
    {
        std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("Bee")
            .join("networks.d")
    }
}

/// 本机实例名与网络展示名称无关，默认使用网络 ID 的小写十六进制形式。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instance(String);

impl std::str::FromStr for Instance {
    type Err = SelectionError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if !valid_instance(value) {
            return Err(SelectionError::InvalidName);
        }
        Ok(Self(value.to_owned()))
    }
}

impl Instance {
    pub fn for_network(network: bee_core::NetworkId) -> Self {
        Self(bee_core::encoding::hex(&network))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn member_socket(&self) -> PathBuf {
        Path::new("/run/bee").join(&self.0).join("member.sock")
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SelectionError {
    #[error("实例名须为 1 至 32 个小写字母、数字或连字符，不能以连字符开头")]
    InvalidName,
    #[error("不能同时指定实例和控制入口")]
    ConflictingTargets,
    #[error("无法读取实例注册表 {path}，{error}", path = .0.display(), error = .1)]
    Registry(PathBuf, #[source] io::Error),
    #[error("实例注册项 {} 无法使用，{}", .0.display(), .1)]
    InvalidEntry(PathBuf, String),
    #[error("实例 {0} 未注册")]
    NotFound(String),
    #[error("实例 {0} 已禁用")]
    Disabled(String),
    #[error("没有已启用的实例")]
    NoEnabled,
    #[error("无法确定默认实例，请用 --instance 指定以下实例之一：{}", .0.join("、"))]
    Ambiguous(Vec<String>),
    #[error("实例 {0} 没有在注册项中配置 member_socket，请配置后重试或使用 --socket")]
    NoMemberSocket(String),
    #[error("实例 {0} 没有配置管理入口")]
    NoAdmin(String),
}

impl<T: Registration> Registry<T> {
    /// 自动选择时拒绝不完整的注册表，避免把读取失败误当成只有一个实例。
    pub fn select(&self, requested: Option<&Instance>) -> Result<&T, SelectionError> {
        let directory = directory();
        if let Some(error) = self.errors.iter().find(|error| {
            requested.is_none_or(|instance| {
                error.path.file_stem().and_then(|s| s.to_str()) == Some(instance.as_str()) || error.path == directory
            })
        }) {
            return Err(SelectionError::InvalidEntry(error.path.clone(), error.message.clone()));
        }
        if let Some(instance) = requested {
            let network = self
                .networks
                .iter()
                .find(|network| network.instance() == instance.as_str())
                .ok_or_else(|| SelectionError::NotFound(instance.0.clone()))?;
            if !network.enabled() {
                return Err(SelectionError::Disabled(instance.0.clone()));
            }
            return Ok(network);
        }
        let enabled: Vec<_> = self.networks.iter().filter(|network| network.enabled()).collect();
        match enabled.as_slice() {
            [] => Err(SelectionError::NoEnabled),
            [network] => Ok(network),
            _ => {
                let mut defaults = enabled.iter().copied().filter(|network| network.is_default());
                if let (Some(network), None) = (defaults.next(), defaults.next()) {
                    return Ok(network);
                }
                Err(SelectionError::Ambiguous(
                    enabled.iter().map(|network| network.instance().to_owned()).collect(),
                ))
            }
        }
    }
}

pub fn resolve(instance: Option<&Instance>) -> Result<Network, SelectionError> {
    let directory = directory();
    let registry = load(&directory).map_err(|error| SelectionError::Registry(directory, error))?;
    registry.select(instance).cloned()
}

/// 按成员配置路径查网络名；Windows host 用它命名连接配置文件。
pub fn name_for_member_config(path: &Path) -> Option<String> {
    load(&directory())
        .ok()?
        .networks
        .into_iter()
        .find(|network| network.member_config == path)
        .map(|network| network.name)
}

/// 管理认证使用同一次注册表选择得到的网络和身份，显式入口不附带信任信息。
pub struct ControlTarget {
    pub socket: PathBuf,
    pub network: Option<bee_core::NetworkId>,
    pub signer_file: Option<PathBuf>,
}

pub fn control_target(
    socket: Option<PathBuf>,
    instance: Option<&Instance>,
    admin: bool,
) -> Result<ControlTarget, SelectionError> {
    if let Some(socket) = socket {
        if instance.is_some() {
            return Err(SelectionError::ConflictingTargets);
        }
        return Ok(ControlTarget {
            socket,
            network: None,
            signer_file: None,
        });
    }
    if admin {
        let entry = resolve(instance)?;
        let network = bee_core::encoding::decode(&entry.network)
            .ok_or_else(|| SelectionError::InvalidEntry(entry.member_config, "网络 ID 无效".into()))?;
        Ok(ControlTarget {
            socket: entry.admin_socket.ok_or(SelectionError::NoAdmin(entry.instance))?,
            network: Some(network),
            signer_file: entry.signer_file,
        })
    } else {
        let directory = directory();
        let registry = load_public(&directory).map_err(|error| SelectionError::Registry(directory, error))?;
        let entry = registry.select(instance)?;
        Ok(ControlTarget {
            socket: entry
                .member_socket
                .clone()
                .ok_or_else(|| SelectionError::NoMemberSocket(entry.instance.clone()))?,
            network: None,
            signer_file: None,
        })
    }
}

pub fn control_socket(
    socket: Option<PathBuf>,
    instance: Option<&Instance>,
    admin: bool,
) -> Result<PathBuf, SelectionError> {
    Ok(control_target(socket, instance, admin)?.socket)
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// Linux 独立成员的缺省路径。只按配置文件所在目录推导，不访问注册表或改写配置。
#[cfg(target_os = "linux")]
pub struct MemberPaths {
    pub identity_file: PathBuf,
    pub ticket_file: PathBuf,
    pub state_dir: PathBuf,
    pub control_socket: PathBuf,
}

#[cfg(target_os = "linux")]
impl MemberPaths {
    pub fn for_config(config: &Path) -> io::Result<Self> {
        let path = std::path::absolute(config)?;
        let directory = path.parent().ok_or_else(|| invalid("invalid member_config"))?;
        Ok(Self {
            identity_file: directory.join("identity"),
            ticket_file: directory.join("member.tckt"),
            state_dir: directory.join("state"),
            control_socket: directory.join("member.sock"),
        })
    }
}

/// 成员配置中注册表需要核对的路径和公钥视图；其余成员字段不在此处解释。
#[derive(Deserialize)]
struct MemberConfigView {
    #[serde(default)]
    ticket_file: Option<String>,
    #[serde(default)]
    control_socket: Option<String>,
    #[serde(default)]
    admin_socket: Option<String>,
    #[serde(default)]
    admin_public_key: Option<String>,
    #[cfg(windows)]
    #[serde(default)]
    admin_public: Option<String>,
}

fn member_view(bytes: &[u8]) -> io::Result<MemberConfigView> {
    crate::toml_config::deserialize(bytes).map_err(|_| invalid("invalid member configuration"))
}

fn absolute_text(text: Option<&str>, field: &str) -> io::Result<PathBuf> {
    let text = text.ok_or_else(|| invalid(format!("missing {field}")))?;
    let path = PathBuf::from(text);
    if !path.is_absolute() || path.file_name().is_none() || text.as_bytes().contains(&0) {
        return Err(invalid(format!("invalid {field}")));
    }
    Ok(path)
}

fn hex<const N: usize>(value: &str, what: &str) -> io::Result<[u8; N]> {
    bee_core::encoding::decode(value)
        .ok_or_else(|| invalid(format!("{what} must be {} lowercase hexadecimal characters", N * 2)))
}

fn parse_raw(path: &Path, bytes: &[u8]) -> io::Result<RawNetwork> {
    let raw: RawNetwork = crate::toml_config::deserialize(bytes).map_err(|_| invalid("invalid registry TOML"))?;
    if !valid_instance(&raw.instance)
        || path.file_name().and_then(|v| v.to_str()) != Some(&format!("{}.toml", raw.instance))
    {
        return Err(invalid("instance does not match its filename or has an invalid name"));
    }
    if raw.name.trim().is_empty() {
        return Err(invalid("name is empty"));
    }
    hex::<6>(&raw.network, "network identifier")?;
    if !raw.member_config.is_absolute() || raw.member_config.file_name().is_none() {
        return Err(invalid("member_config must be an absolute file path"));
    }
    if raw.signer_file.as_ref().is_some_and(|path| !valid_absolute(path)) {
        return Err(invalid("signer_file must be an absolute file path"));
    }
    if raw.member_socket.as_ref().is_some_and(|path| !valid_absolute(path)) {
        return Err(invalid("member_socket must be an absolute file path"));
    }
    if raw.admin_socket.as_ref().is_some_and(|path| !valid_absolute(path)) {
        return Err(invalid("admin_socket must be an absolute file path"));
    }
    if raw.admin_socket.is_some() != raw.admin_public_key.is_some() {
        return Err(invalid("admin_socket and admin_public_key must be configured together"));
    }
    if let Some(text) = raw.admin_public_key.as_deref() {
        hex::<32>(text, "admin public key")?;
    }
    Ok(raw)
}

fn valid_absolute(path: &Path) -> bool {
    path.is_absolute() && path.file_name().is_some() && !path.as_os_str().as_encoded_bytes().contains(&0)
}

fn parse_public(path: &Path, bytes: &[u8]) -> io::Result<PublicNetwork> {
    let raw = parse_raw(path, bytes)?;
    let admin_public_key = raw
        .admin_public_key
        .as_deref()
        .map(|text| hex::<32>(text, "admin public key"))
        .transpose()?;
    Ok(PublicNetwork {
        instance: raw.instance,
        name: raw.name,
        network: raw.network,
        enabled: raw.enabled,
        is_default: raw.is_default,
        member_socket: raw.member_socket,
        signer_file: raw.signer_file,
        admin_socket: raw.admin_socket,
        admin_public_key,
    })
}

fn parse_entry(path: &Path, bytes: &[u8]) -> io::Result<Network> {
    let raw = parse_raw(path, bytes)?;
    verify_member(raw)
}

fn member_read_error(field: &str, error: crate::ConfigError) -> io::Error {
    match error {
        crate::ConfigError::Io(e) => io::Error::new(e.kind(), format!("{field}: {e}")),
        other => invalid(format!("{field}: {other}")),
    }
}

fn verify_member(raw: RawNetwork) -> io::Result<Network> {
    let expected = hex::<6>(&raw.network, "network identifier")?;
    let member = protected(&raw.member_config, MAX_CONFIG).map_err(|e| member_read_error("member_config", e))?;
    let member = member_view(&member)?;
    #[cfg(target_os = "linux")]
    let defaults = MemberPaths::for_config(&raw.member_config)?;
    let ticket_path = match member.ticket_file.as_deref() {
        Some(path) => Path::new(path),
        #[cfg(target_os = "linux")]
        None => &defaults.ticket_file,
        #[cfg(windows)]
        None => return Err(invalid("missing ticket_file")),
    };
    let ticket = protected(ticket_path, TICKET_LEN).map_err(|e| member_read_error("ticket_file", e))?;
    let ticket = Ticket::decode(&ticket).map_err(|e| invalid(format!("invalid ticket: {e}")))?;
    if ticket.claims.network != expected {
        return Err(invalid("network does not match member ticket"));
    }
    let member_socket = match member.control_socket.as_deref() {
        #[cfg(target_os = "linux")]
        None => defaults.control_socket,
        socket => absolute_text(socket, "control_socket")?,
    };
    if raw
        .member_socket
        .as_ref()
        .is_some_and(|socket| socket != &member_socket)
    {
        return Err(invalid("member_socket does not match member control_socket"));
    }
    let admin_socket = member
        .admin_socket
        .as_deref()
        .map(|socket| absolute_text(Some(socket), "admin_socket"))
        .transpose()?;
    let admin_public_key = member
        .admin_public_key
        .as_deref()
        .map(|text| hex::<32>(text, "public key"))
        .transpose()?;
    if admin_socket.is_some() != admin_public_key.is_some() {
        return Err(invalid("admin_socket and admin_public_key must be configured together"));
    }
    let registry_admin = match (&raw.admin_socket, raw.admin_public_key.as_deref()) {
        (Some(socket), Some(text)) => Some((socket.clone(), hex::<32>(text, "admin public key")?)),
        (None, None) => None,
        _ => {
            return Err(invalid("admin_socket and admin_public_key must be configured together"));
        }
    };
    if let Some((socket, key)) = &registry_admin {
        if admin_socket.as_ref() != Some(socket) {
            return Err(invalid("admin_socket does not match member configuration"));
        }
        if admin_public_key != Some(*key) {
            return Err(invalid("admin_public_key does not match member configuration"));
        }
    }
    Ok(Network {
        instance: raw.instance,
        name: raw.name,
        network: raw.network,
        member_config: raw.member_config,
        enabled: raw.enabled,
        is_default: raw.is_default,
        signer_file: raw.signer_file,
        member_socket,
        admin_socket,
        admin_public_key,
    })
}

/// Load a root-owned 0755 directory of root-owned 0644 registry documents.
/// The directory descriptor remains pinned during enumeration and reads.
pub fn load(directory: &Path) -> io::Result<Registry> {
    load_with(directory, parse_entry)
}

/// 仅读取受信任的公开注册项，不访问成员配置或票据。
pub fn load_public(directory: &Path) -> io::Result<Registry<PublicNetwork>> {
    load_with(directory, parse_public)
}

#[cfg(unix)]
fn load_with<T: Registration>(directory: &Path, parse: fn(&Path, &[u8]) -> io::Result<T>) -> io::Result<Registry<T>> {
    let directory_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(directory)?;
    let metadata = directory_file.metadata()?;
    if !metadata.is_dir() || metadata.uid() != 0 || metadata.gid() != 0 || metadata.mode() & 0o7777 != 0o755 {
        return Err(invalid("registry directory must be root:root 0755"));
    }
    let pinned = PathBuf::from(format!("/proc/self/fd/{}", directory_file.as_raw_fd()));
    let mut result: Registry<T> = Registry::default();
    let mut seen: HashMap<String, usize> = HashMap::new();
    for item in fs::read_dir(&pinned)? {
        let item = item?;
        let path = directory.join(item.file_name());
        let parsed = (|| {
            let mut file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(pinned.join(item.file_name()))?;
            let metadata = file.metadata()?;
            if !metadata.is_file()
                || metadata.uid() != 0
                || metadata.gid() != 0
                || metadata.mode() & 0o7777 != 0o644
                || metadata.len() > MAX_CONFIG as u64
            {
                return Err(invalid("registry file must be root:root 0644 and bounded"));
            }
            let mut bytes = Vec::new();
            Read::by_ref(&mut file)
                .take(MAX_CONFIG as u64 + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() > MAX_CONFIG {
                return Err(invalid("registry file too large"));
            }
            parse(&path, &bytes)
        })();
        record(&mut result, directory, path, parsed, &mut seen);
    }
    finish(result)
}

#[cfg(windows)]
fn load_with<T: Registration>(directory: &Path, parse: fn(&Path, &[u8]) -> io::Result<T>) -> io::Result<Registry<T>> {
    let directory_file = crate::protected::SharedDir::open(directory)?;
    let mut result: Registry<T> = Registry::default();
    let mut seen: HashMap<String, usize> = HashMap::new();
    for name in directory_file.entries()? {
        let path = directory.join(&name);
        let parsed = directory_file
            .read_file(&name, MAX_CONFIG)
            .and_then(|bytes| parse(&path, &bytes));
        record(&mut result, directory, path, parsed, &mut seen);
    }
    finish(result)
}

fn record<T: Registration>(
    result: &mut Registry<T>,
    directory: &Path,
    path: PathBuf,
    parsed: io::Result<T>,
    seen: &mut HashMap<String, usize>,
) {
    match parsed {
        Ok(network) => {
            if let Some(previous) = seen.get(network.network()).copied() {
                result.errors.push(EntryError {
                    path: path.clone(),
                    message: format!(
                        "duplicate network also registered by {}",
                        result.networks[previous].instance()
                    ),
                });
                result.errors.push(EntryError {
                    path: directory.join(format!("{}.toml", result.networks[previous].instance())),
                    message: format!("duplicate network also registered by {}", network.instance()),
                });
                result.networks[previous].disable();
            } else {
                seen.insert(network.network().to_owned(), result.networks.len());
                result.networks.push(network);
            }
        }
        Err(error) => result.errors.push(EntryError {
            path,
            message: error.to_string(),
        }),
    }
}

fn finish<T: Registration>(mut result: Registry<T>) -> io::Result<Registry<T>> {
    result.networks.sort_by(|a, b| a.instance().cmp(b.instance()));
    result.errors.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(result)
}

/// 为 Windows 服务写入一个公开只读实例注册项。
#[cfg(windows)]
pub fn register(instance: &str, name: &str, member_config: &Path) -> io::Result<()> {
    if !valid_instance(instance) || name.trim().is_empty() {
        return Err(invalid("invalid instance or network name"));
    }
    if !member_config.is_absolute() {
        return Err(invalid("member_config must be an absolute file path"));
    }
    let config_text = member_config
        .to_str()
        .ok_or_else(|| invalid("member_config must be valid UTF-8"))?;
    let member = protected(member_config, MAX_CONFIG).map_err(|error| invalid(format!("member_config: {error}")))?;
    let member = member_view(&member)?;
    let ticket_path = member
        .ticket_file
        .as_deref()
        .ok_or_else(|| invalid("missing ticket_file"))?;
    let ticket =
        protected(Path::new(ticket_path), TICKET_LEN).map_err(|error| invalid(format!("ticket_file: {error}")))?;
    let ticket = Ticket::decode(&ticket).map_err(|error| invalid(format!("invalid ticket: {error}")))?;
    let control_socket = absolute_text(member.control_socket.as_deref(), "control_socket")?;
    let control_socket = control_socket
        .to_str()
        .ok_or_else(|| invalid("control_socket must be valid UTF-8"))?;
    let admin_socket = member
        .admin_socket
        .as_deref()
        .map(|socket| absolute_text(Some(socket), "admin_socket"))
        .transpose()?
        .map(|path| {
            path.to_str()
                .map(str::to_owned)
                .ok_or_else(|| invalid("admin_socket must be valid UTF-8"))
        })
        .transpose()?;
    let admin_public_key = member
        .admin_public_key
        .as_deref()
        .or(member.admin_public.as_deref())
        .map(|text| {
            hex::<32>(text, "public key")?;
            Ok::<_, io::Error>(text.to_owned())
        })
        .transpose()?;
    if admin_socket.is_some() != admin_public_key.is_some() {
        return Err(invalid("admin_socket and admin_public_key must be configured together"));
    }
    let mut doc = toml_edit::DocumentMut::new();
    doc["instance"] = toml_edit::value(instance);
    doc["name"] = toml_edit::value(name);
    doc["network"] = toml_edit::value(bee_core::encoding::hex(&ticket.claims.network));
    doc["member_config"] = toml_edit::value(config_text);
    doc["member_socket"] = toml_edit::value(control_socket);
    if let Some(socket) = admin_socket {
        doc["admin_socket"] = toml_edit::value(socket);
    }
    if let Some(key) = admin_public_key {
        doc["admin_public_key"] = toml_edit::value(key);
    }
    let rendered = doc.to_string();
    let file_name = format!("{instance}.toml");
    parse_entry(Path::new(&file_name), rendered.as_bytes()).map_err(|error| invalid(error.to_string()))?;
    let registry = crate::protected::SharedDir::open_or_create(&directory())?;
    registry.write_new_file(std::ffi::OsStr::new(&file_name), rendered.as_bytes())
}

/// 移除一个 Windows 实例注册项；目录或文件已经不存在时返回 NotFound。
#[cfg(windows)]
pub fn unregister(instance: &str) -> io::Result<()> {
    if !valid_instance(instance) {
        return Err(invalid("invalid instance name"));
    }
    let registry = crate::protected::SharedDir::open(&directory())?;
    registry.remove_file(std::ffi::OsStr::new(&format!("{instance}.toml")))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use bee_core::{identity::Identity, membership::TicketClaims};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn registry_checks_ticket_network_and_instance() {
        let directory = std::env::temp_dir().join(format!(
            "bee-network-registry-{}-{:x}",
            std::process::id(),
            u64::from_be_bytes(bee_core::random().unwrap())
        ));
        fs::create_dir(&directory).unwrap();
        let ticket_path = directory.join("member.tckt");
        let member_path = directory.join("member.toml");
        let issuer = Identity::generate().unwrap();
        let ticket = Ticket::sign(
            TicketClaims {
                network: [1; 6],
                subject: issuer.public(),
                revision: 1,
                not_before: 1,
                expires: u64::MAX,
                relay: false,
                data: true,
                revoked: false,
            },
            &issuer,
        )
        .unwrap();
        let encoded = ticket.encode().unwrap();
        fs::write(&ticket_path, &encoded).unwrap();
        fs::set_permissions(&ticket_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(
            &member_path,
            format!(
                "ticket_file = '{}'\ncontrol_socket = '/tmp/member.sock'\n",
                ticket_path.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&member_path, fs::Permissions::from_mode(0o600)).unwrap();
        let entry = format!(
            "instance = 'home'\nname = 'Home'\nnetwork = '{}'\nmember_config = '{}'\n",
            "01".repeat(6),
            member_path.display()
        );
        assert_eq!(
            parse_entry(Path::new("home.toml"), entry.as_bytes())
                .unwrap()
                .member_socket,
            Path::new("/tmp/member.sock")
        );
        fs::write(&member_path, b"# use adjacent member files\n").unwrap();
        assert_eq!(
            parse_entry(Path::new("home.toml"), entry.as_bytes())
                .unwrap()
                .member_socket,
            directory.join("member.sock")
        );
        assert!(parse_entry(Path::new("other.toml"), entry.as_bytes()).is_err());
        assert!(
            parse_entry(
                Path::new("home.toml"),
                entry.replace(&"01".repeat(6), &"02".repeat(6)).as_bytes()
            )
            .is_err()
        );
        assert!(!valid_instance("a/../b"));
        assert!(!valid_instance("Upper"));
        assert!(!valid_instance("-leading"));
        assert!(!valid_instance(&"a".repeat(33)));
        assert!(hex::<6>(&"AA".repeat(6), "network identifier").is_err());

        fs::write(&ticket_path, &encoded[..encoded.len() - 1]).unwrap();
        let error = parse_entry(Path::new("home.toml"), entry.as_bytes()).unwrap_err();
        assert_eq!(error.to_string(), "invalid ticket: The ticket length is invalid");

        let mut bad_magic = encoded;
        bad_magic[0] ^= 1;
        fs::write(&ticket_path, bad_magic).unwrap();
        let error = parse_entry(Path::new("home.toml"), entry.as_bytes()).unwrap_err();
        assert_eq!(error.to_string(), "invalid ticket: invalid magic in membership ticket");
        fs::remove_dir_all(directory).unwrap();
    }
}
