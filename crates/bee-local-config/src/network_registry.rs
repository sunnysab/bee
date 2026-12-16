//! 本机实例注册表，供节点工具和管理桥共用。
use crate::protected;
use bee_core::membership::{TICKET_LEN, Ticket};
use serde::Deserialize;
use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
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

/// Valid entries and per-entry failures from one scan.
#[derive(Debug, Default)]
pub struct Registry {
    pub networks: Vec<Network>,
    pub errors: Vec<EntryError>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNetwork {
    #[serde(default)]
    signer_file: Option<PathBuf>,
    instance: String,
    name: String,
    network: String,
    member_config: PathBuf,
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

pub const DIRECTORY: &str = "/etc/bee/networks.d";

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
        use std::fmt::Write;
        let mut name = String::with_capacity(network.len() * 2);
        for byte in network {
            write!(name, "{byte:02x}").expect("写入 String 不会失败");
        }
        Self(name)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn member_socket(&self) -> PathBuf {
        Path::new("/run/bee").join(&self.0).join("member.sock")
    }
}

#[derive(Debug)]
pub enum SelectionError {
    InvalidName,
    ConflictingTargets,
    Registry(io::Error),
    InvalidEntry(PathBuf, String),
    NotFound(String),
    Disabled(String),
    NoEnabled,
    Ambiguous(Vec<String>),
    NoAdmin(String),
}

impl std::fmt::Display for SelectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ConflictingTargets => write!(f, "不能同时指定实例和控制入口"),
            Self::InvalidName => write!(
                f,
                "实例名须为 1 至 32 个小写字母、数字或连字符，不能以连字符开头"
            ),
            Self::Registry(error) => write!(f, "无法读取实例注册表 {DIRECTORY}，{error}"),
            Self::InvalidEntry(path, reason) => {
                write!(f, "实例注册项 {} 无法使用，{reason}", path.display())
            }
            Self::NotFound(name) => write!(f, "实例 {name} 未注册"),
            Self::Disabled(name) => write!(f, "实例 {name} 已禁用"),
            Self::NoEnabled => write!(f, "没有已启用的实例"),
            Self::Ambiguous(names) => write!(
                f,
                "无法确定默认实例，请用 --instance 指定以下实例之一：{}",
                names.join("、")
            ),
            Self::NoAdmin(name) => write!(f, "实例 {name} 没有配置管理入口"),
        }
    }
}

impl std::error::Error for SelectionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Registry(error) => Some(error),
            _ => None,
        }
    }
}

impl Registry {
    /// 自动选择时拒绝不完整的注册表，避免把读取失败误当成只有一个实例。
    pub fn select(&self, requested: Option<&Instance>) -> Result<&Network, SelectionError> {
        if let Some(error) = self.errors.iter().find(|error| {
            requested.is_none_or(|instance| {
                error.path.file_stem().and_then(|s| s.to_str()) == Some(instance.as_str())
                    || error.path == Path::new(DIRECTORY)
            })
        }) {
            return Err(SelectionError::InvalidEntry(
                error.path.clone(),
                error.message.clone(),
            ));
        }
        if let Some(instance) = requested {
            let network = self
                .networks
                .iter()
                .find(|network| network.instance == instance.as_str())
                .ok_or_else(|| SelectionError::NotFound(instance.0.clone()))?;
            if !network.enabled {
                return Err(SelectionError::Disabled(instance.0.clone()));
            }
            return Ok(network);
        }
        let enabled: Vec<_> = self
            .networks
            .iter()
            .filter(|network| network.enabled)
            .collect();
        match enabled.as_slice() {
            [] => Err(SelectionError::NoEnabled),
            [network] => Ok(network),
            _ => {
                let mut defaults = enabled.iter().copied().filter(|network| network.is_default);
                if let (Some(network), None) = (defaults.next(), defaults.next()) {
                    return Ok(network);
                }
                Err(SelectionError::Ambiguous(
                    enabled
                        .iter()
                        .map(|network| network.instance.clone())
                        .collect(),
                ))
            }
        }
    }
}

pub fn resolve(instance: Option<&Instance>) -> Result<Network, SelectionError> {
    let registry = load(Path::new(DIRECTORY)).map_err(SelectionError::Registry)?;
    registry.select(instance).cloned()
}

pub fn control_socket(
    socket: Option<PathBuf>,
    instance: Option<&Instance>,
    admin: bool,
) -> Result<PathBuf, SelectionError> {
    if let Some(path) = socket {
        if instance.is_some() {
            return Err(SelectionError::ConflictingTargets);
        }
        return Ok(path);
    }
    let network = resolve(instance)?;
    if admin {
        network
            .admin_socket
            .ok_or(SelectionError::NoAdmin(network.instance))
    } else {
        Ok(network.member_socket)
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn absolute_path(value: &serde_json::Value, field: &str) -> io::Result<PathBuf> {
    let text = value
        .get(field)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid(format!("missing {field}")))?;
    let path = PathBuf::from(text);
    if !path.is_absolute() || path.file_name().is_none() || text.as_bytes().contains(&0) {
        return Err(invalid(format!("invalid {field}")));
    }
    Ok(path)
}

fn hex<const N: usize>(value: &str, what: &str) -> io::Result<[u8; N]> {
    if value.len() != N * 2
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(invalid(format!(
            "{what} must be {} lowercase hexadecimal characters",
            N * 2
        )));
    }
    let mut bytes = [0; N];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|_| invalid("invalid hexadecimal"))?;
    }
    Ok(bytes)
}

fn parse_entry(path: &Path, bytes: &[u8]) -> io::Result<Network> {
    let raw: RawNetwork =
        crate::toml_config::deserialize(bytes).map_err(|_| invalid("invalid registry TOML"))?;
    if !valid_instance(&raw.instance)
        || path.file_name().and_then(|v| v.to_str()) != Some(&format!("{}.toml", raw.instance))
    {
        return Err(invalid(
            "instance does not match its filename or has an invalid name",
        ));
    }
    if raw.name.trim().is_empty() {
        return Err(invalid("name is empty"));
    }
    let expected = hex::<6>(&raw.network, "network identifier")?;
    if !raw.member_config.is_absolute() || raw.member_config.file_name().is_none() {
        return Err(invalid("member_config must be an absolute file path"));
    }
    let member = protected(&raw.member_config, MAX_CONFIG)
        .map_err(|e| invalid(format!("member_config: {e}")))?;
    let member: serde_json::Value = crate::toml_config::value_tree(&member)
        .map_err(|_| invalid("invalid member configuration"))?;
    let ticket_path = member
        .get("ticket_file")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid("missing ticket_file"))?;
    let ticket = protected(Path::new(ticket_path), TICKET_LEN)
        .map_err(|e| invalid(format!("ticket_file: {e}")))?;
    let ticket = Ticket::decode(&ticket).map_err(|e| invalid(format!("invalid ticket: {e}")))?;
    if ticket.claims.network != expected {
        return Err(invalid("network does not match member ticket"));
    }
    let member_socket = absolute_path(&member, "control_socket")?;
    let admin_socket = member
        .get("admin_socket")
        .map(|_| absolute_path(&member, "admin_socket"))
        .transpose()?;
    if raw
        .signer_file
        .as_ref()
        .is_some_and(|path| !path.is_absolute() || path.file_name().is_none())
    {
        return Err(invalid("signer_file must be an absolute file path"));
    }
    let admin_public_key = member
        .get("admin_public_key")
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| invalid("invalid admin_public_key"))
                .and_then(|text| hex::<32>(text, "public key"))
        })
        .transpose()?;
    if admin_socket.is_some() != admin_public_key.is_some() {
        return Err(invalid(
            "admin_socket and admin_public_key must be configured together",
        ));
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
    let directory_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(directory)?;
    let metadata = directory_file.metadata()?;
    if !metadata.is_dir()
        || metadata.uid() != 0
        || metadata.gid() != 0
        || metadata.mode() & 0o7777 != 0o755
    {
        return Err(invalid("registry directory must be root:root 0755"));
    }
    let pinned = PathBuf::from(format!("/proc/self/fd/{}", directory_file.as_raw_fd()));
    let mut result = Registry::default();
    let mut seen: HashMap<String, usize> = HashMap::new();
    for item in fs::read_dir(&pinned)? {
        let item = match item {
            Ok(item) => item,
            Err(error) => {
                result.errors.push(EntryError {
                    path: directory.to_path_buf(),
                    message: error.to_string(),
                });
                continue;
            }
        };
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
            parse_entry(&path, &bytes)
        })();
        match parsed {
            Ok(network) => {
                if let Some(previous) = seen.get(&network.network).copied() {
                    result.errors.push(EntryError {
                        path: path.clone(),
                        message: format!(
                            "duplicate network also registered by {}",
                            result.networks[previous].instance
                        ),
                    });
                    result.errors.push(EntryError {
                        path: directory
                            .join(format!("{}.toml", result.networks[previous].instance)),
                        message: format!(
                            "duplicate network also registered by {}",
                            network.instance
                        ),
                    });
                    result.networks[previous].enabled = false;
                } else {
                    seen.insert(network.network.clone(), result.networks.len());
                    result.networks.push(network);
                }
            }
            Err(error) => result.errors.push(EntryError {
                path,
                message: error.to_string(),
            }),
        }
    }
    result.networks.sort_by(|a, b| a.instance.cmp(&b.instance));
    result.errors.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(result)
}

#[cfg(test)]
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
        let ticket_path = directory.join("ticket");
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
        assert!(parse_entry(Path::new("home.toml"), entry.as_bytes()).is_ok());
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
        assert_eq!(error.to_string(), "invalid ticket: BAD_TICKET_LENGTH");

        let mut bad_magic = encoded;
        bad_magic[0] ^= 1;
        fs::write(&ticket_path, bad_magic).unwrap();
        let error = parse_entry(Path::new("home.toml"), entry.as_bytes()).unwrap_err();
        assert_eq!(error.to_string(), "invalid ticket: BAD_TICKET_MAGIC");
        fs::remove_dir_all(directory).unwrap();
    }
}
