//! Static host policy for the ordinary-host member TUN entry.
//!
//! The privileged host side reads exactly one administrator-owned document, pins its own
//! executable, and refuses anything outside that policy. This module checks policy only: it
//! creates no device, installs no address or route, starts no process and speaks no parent/child
//! protocol. Member identity, tickets and durable state stay with the unprivileged side, so
//! `member_config` is validated as a path and never opened here.
use bee_core::{Error, Result, routing::CidrPrefix};
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    ffi::{CString, OsStr},
    fs::{File, OpenOptions},
    io::Read,
    net::{IpAddr, Ipv4Addr},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Path, PathBuf},
};

/// `IFNAMSIZ` minus the NUL, the same bound the kernel interface name has.
const NAME_MAX: usize = 15;
/// Unchanged from the existing protected member configuration.
const MAX_BYTES: usize = 64 * 1024;
const MAX_PREFIXES: usize = 16;
pub(crate) const MAX_COEXIST: usize = 8;
/// One link never needs more addresses, routes or endpoints than this.
const MAX_ENTRIES: usize = 512;
const ROOT_UID: u32 = 0;
/// Directories may not be writable by group or other users.
const SHARED_WRITE: u32 = 0o022;
/// The only accepted mode for the configuration file itself.
const CONFIG_MODE: u32 = 0o600;

const HOST_CONFIG_PATH: &str = "HOST_CONFIG_PATH";
const HOST_CONFIG_SYMLINK: &str = "HOST_CONFIG_SYMLINK";
const HOST_CONFIG_DIRECTORY: &str = "HOST_CONFIG_DIRECTORY";
const HOST_CONFIG_OPEN: &str = "HOST_CONFIG_OPEN";
const HOST_CONFIG_READ: &str = "HOST_CONFIG_READ";
const HOST_CONFIG_NOT_FILE: &str = "HOST_CONFIG_NOT_FILE";
const HOST_CONFIG_OWNER: &str = "HOST_CONFIG_OWNER";
const HOST_CONFIG_MODE: &str = "HOST_CONFIG_MODE";
const HOST_CONFIG_SIZE: &str = "HOST_CONFIG_SIZE";
const HOST_CONFIG_JSON: &str = "HOST_CONFIG_JSON";
const HOST_MEMBER_CONFIG_PATH: &str = "HOST_MEMBER_CONFIG_PATH";
const HOST_RUNTIME_UID: &str = "HOST_RUNTIME_UID";
const HOST_RUNTIME_GID: &str = "HOST_RUNTIME_GID";
const HOST_TUN_NAME: &str = "HOST_TUN_NAME";
const HOST_PREFIX_COUNT: &str = "HOST_PREFIX_COUNT";
const HOST_PREFIX_FORMAT: &str = "HOST_PREFIX_FORMAT";
const HOST_PREFIX_HOST_BITS: &str = "HOST_PREFIX_HOST_BITS";
const HOST_PREFIX_SCOPE: &str = "HOST_PREFIX_SCOPE";
const HOST_PREFIX_OVERLAP: &str = "HOST_PREFIX_OVERLAP";
const HOST_ADDRESS_LIMIT: &str = "HOST_ADDRESS_LIMIT";
const HOST_ROUTE_LIMIT: &str = "HOST_ROUTE_LIMIT";
const HOST_ENDPOINT_LIMIT: &str = "HOST_ENDPOINT_LIMIT";
const HOST_NAT_LIMIT: &str = "HOST_NAT_LIMIT";
const HOST_FORWARD_LIMIT: &str = "HOST_FORWARD_LIMIT";
const HOST_VIEW_OVERLAP: &str = "HOST_VIEW_OVERLAP";
const HOST_VIEW_OUTSIDE: &str = "HOST_VIEW_OUTSIDE";
const HOST_ENDPOINT_CONFLICT: &str = "HOST_ENDPOINT_CONFLICT";
const HOST_EXECUTABLE_PATH: &str = "HOST_EXECUTABLE_PATH";
const HOST_EXECUTABLE_SYMLINK: &str = "HOST_EXECUTABLE_SYMLINK";
const HOST_EXECUTABLE_DIRECTORY: &str = "HOST_EXECUTABLE_DIRECTORY";
const HOST_EXECUTABLE_OPEN: &str = "HOST_EXECUTABLE_OPEN";
const HOST_EXECUTABLE_NOT_FILE: &str = "HOST_EXECUTABLE_NOT_FILE";
const HOST_EXECUTABLE_OWNER: &str = "HOST_EXECUTABLE_OWNER";
const HOST_EXECUTABLE_MODE: &str = "HOST_EXECUTABLE_MODE";

/// One parsed, administrator-approved private prefix from `allowed_prefixes`.
///
/// The address is stored with its host bits already cleared, so `contains` is a plain mask
/// comparison and no caller can widen the administrator's choice by reusing this type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Prefix {
    pub(super) address: IpAddr,
    pub(super) length: u8,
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
        let (text, length) = value
            .split_once('/')
            .ok_or(Error::Invalid(HOST_PREFIX_FORMAT))?;
        let length: u8 = length
            .parse()
            .map_err(|_| Error::Invalid(HOST_PREFIX_FORMAT))?;
        let domain: IpAddr = text
            .parse()
            .map_err(|_| Error::Invalid(HOST_PREFIX_FORMAT))?;
        let (address, maximum): (IpAddr, u8) = match domain {
            IpAddr::V4(address) => (IpAddr::V4(address), 32),
            IpAddr::V6(address) => (IpAddr::V6(address), 128),
        };
        // Zero is the default route and nothing else, so it is a format error here, not a scope.
        if !(1..=maximum).contains(&length) {
            return Err(Error::Invalid(HOST_PREFIX_FORMAT));
        }
        let canonical = match address {
            IpAddr::V4(address) => u32::from(address) & !v4_mask(length) == 0,
            IpAddr::V6(address) => u128::from(address) & !v6_mask(length) == 0,
        };
        if !canonical {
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
        match (self.address, address) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                u32::from(address) & v4_mask(self.length) == u32::from(network)
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                u128::from(address) & v6_mask(self.length) == u128::from(network)
            }
            _ => false,
        }
    }

    /// Two parsed prefixes overlap exactly when one contains the other.
    fn overlaps(&self, other: &Self) -> bool {
        match (self.address, other.address) {
            (IpAddr::V4(left), IpAddr::V4(right)) => {
                let length = self.length.min(other.length);
                u32::from(left) & v4_mask(length) == u32::from(right) & v4_mask(length)
            }
            (IpAddr::V6(left), IpAddr::V6(right)) => {
                let length = self.length.min(other.length);
                u128::from(left) & v6_mask(length) == u128::from(right) & v6_mask(length)
            }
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

/// Network mask for a prefix length; a zero length is the only one that shifts the whole width
/// out, so it yields an all-zero mask instead of a panic.
fn v4_mask(length: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(length)).unwrap_or(0)
}

fn v6_mask(length: u8) -> u128 {
    u128::MAX.checked_shl(128 - u32::from(length)).unwrap_or(0)
}

/// One fwmark selector, applied separately to each allowed destination prefix.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Coexist {
    #[serde(deserialize_with = "deserialize_mark")]
    pub(crate) fwmark: u32,
    #[serde(deserialize_with = "deserialize_mark")]
    pub(crate) mask: u32,
    pub(crate) priority: u32,
}

/// Mark text is ASCII decimal or 0x-prefixed hexadecimal, without signs or separators.
pub(crate) fn parse_mark(text: &str) -> Option<u32> {
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        if hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return u32::from_str_radix(hex, 16).ok();
        }
    } else if text.bytes().all(|byte| byte.is_ascii_digit()) {
        return text.parse().ok();
    }
    None
}

fn deserialize_mark<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<u32, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Mark {
        Integer(u32),
        Text(String),
    }
    match Mark::deserialize(deserializer)? {
        Mark::Integer(value) => Ok(value),
        Mark::Text(text) => parse_mark(&text)
            .ok_or_else(|| serde::de::Error::custom("expected an unsigned 32-bit mark")),
    }
}

pub(crate) fn check_coexist(entries: &[Coexist]) -> Result<()> {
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

/// The administrator document. Unknown or repeated fields are refused, including within the
/// optional coexistence entries.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    member_config: String,
    runtime_uid: u32,
    runtime_gid: u32,
    tun_name: String,
    allowed_prefixes: Vec<String>,
    #[serde(default)]
    coexist: Vec<Coexist>,
    /// 缺省时自动协商；显式值只接受 TOML 布尔值。
    #[serde(default, deserialize_with = "deserialize_gso")]
    tun_gso: Option<bool>,
}

fn deserialize_gso<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<bool>, D::Error> {
    bool::deserialize(deserializer).map(Some)
}

/// One parsed `HOST_CONFIG`.
pub(crate) struct Config {
    pub(super) member_config: PathBuf,
    pub(super) runtime_uid: u32,
    pub(super) runtime_gid: u32,
    pub(super) tun_name: String,
    pub(super) allowed_prefixes: Vec<Prefix>,
    pub(super) coexist: Vec<Coexist>,
    /// 缺省为自动协商，显式值指定是否强制启用。
    pub(super) tun_gso: Option<bool>,
}

impl Config {
    /// Reads and checks the document at `path`. The path must already be canonical; each level is
    /// opened with `O_NOFOLLOW` relative to the previously pinned descriptor, so a component that
    /// is replaced between the check and the open cannot redirect the read.
    pub(super) fn load(path: &Path) -> Result<Self> {
        let (directory, name) = pin_parent(path, HOST_CONFIG_PATH)?;
        // O_NONBLOCK keeps a FIFO or device from stalling the open; O_NOCTTY keeps a privileged
        // process from accidentally acquiring a controlling terminal. The shape is checked next.
        let file = open_at(
            &directory,
            name,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY,
        )?;
        check_file(&file)?;
        Self::parse(&read(file)?)
    }

    /// Pure policy check of one document body, usable without root or any file.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(Error::Invalid(HOST_CONFIG_SIZE));
        }
        let raw: Raw =
            crate::toml_config::deserialize(bytes).map_err(|_| Error::Invalid(HOST_CONFIG_JSON))?;
        check_coexist(&raw.coexist)?;
        Ok(Self {
            member_config: member_path(&raw.member_config)?,
            runtime_uid: runtime_id(raw.runtime_uid, HOST_RUNTIME_UID)?,
            runtime_gid: runtime_id(raw.runtime_gid, HOST_RUNTIME_GID)?,
            tun_name: tun_name(&raw.tun_name)?,
            allowed_prefixes: prefixes(&raw.allowed_prefixes)?,
            coexist: raw.coexist,
            tun_gso: raw.tun_gso,
        })
    }

    /// Trust boundary for the address half of one view: the parent checks the whole set before
    /// touching the kernel, and never installs an address that is also a route or a real underlay
    /// endpoint. The gateway half is checked separately by [`Self::check_gateway`].
    pub(super) fn check_addresses(
        &self,
        addresses: &BTreeSet<IpAddr>,
        routes: &BTreeSet<CidrPrefix>,
        endpoints: &BTreeSet<IpAddr>,
    ) -> Result<()> {
        self.check_limits(addresses, routes, endpoints)?;
        for address in addresses {
            if !self
                .allowed_prefixes
                .iter()
                .any(|prefix| prefix.contains(*address))
            {
                return Err(Error::Invalid(HOST_VIEW_OUTSIDE));
            }
            // An address equal to the transport endpoint would steer the member's own
            // underlying traffic into the TUN.
            if endpoints.contains(address) {
                return Err(Error::Invalid(HOST_ENDPOINT_CONFLICT));
            }
            // 本机地址同时被一条路由覆盖，会让它既本地又远端。
            if routes.iter().any(|route| route.contains(*address)) {
                return Err(Error::Invalid(HOST_VIEW_OVERLAP));
            }
        }
        Ok(())
    }

    /// The gateway half: prefixes, the masqueraded subset and whether forwarding is asked for.
    ///
    /// A transit prefix learned from an advertisement is outside the administrator's private
    /// grant by nature, so it is admitted only when this node actually acts as a gateway. Every
    /// other prefix must stay inside `allowed_prefixes`, exactly as before.
    pub(super) fn check_gateway(
        &self,
        routes: &BTreeSet<CidrPrefix>,
        masquerade: &BTreeSet<CidrPrefix>,
        forward: bool,
        endpoints: &BTreeSet<IpAddr>,
    ) -> Result<()> {
        if routes.len() > MAX_ENTRIES {
            return Err(Error::Invalid(HOST_ROUTE_LIMIT));
        }
        // 伪装的前缀是本机 *自己发布* 的前缀，按设计不进 `routes`（那是「通往别处」
        // 的集合），所以不能要求子集关系。但它仍必须有上界：本机被授权处理的地址范围
        // 之外的前缀一旦进入 NAT，成员就能借它访问管理员从未授权的网络。
        // 「有 NAT 必须有转发」另由 `Desired::validate` 在每次下发时判一次。
        if masquerade.len() > MAX_ENTRIES {
            return Err(Error::Invalid(HOST_NAT_LIMIT));
        }
        // 没有转发就没有需要伪装的流量，二者是同一个网关状态的两面。
        if !masquerade.is_empty() && !forward {
            return Err(Error::Invalid(HOST_FORWARD_LIMIT));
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
            let inside = self.allowed_prefixes.iter().any(|allowed| {
                allowed.contains(prefix.addr()) && allowed.length <= prefix.prefix_len()
            });
            if !inside {
                return Err(Error::Invalid(HOST_VIEW_OUTSIDE));
            }
            if endpoints.iter().any(|endpoint| prefix.contains(*endpoint)) {
                return Err(Error::Invalid("HOST_ENDPOINT_CONFLICT"));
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
            if endpoints.iter().any(|endpoint| route.contains(*endpoint)) {
                return Err(Error::Invalid(HOST_ENDPOINT_CONFLICT));
            }
        }
        Ok(())
    }

    /// Bounded sets, before either half looks at a single entry.
    fn check_limits(
        &self,
        addresses: &BTreeSet<IpAddr>,
        routes: &BTreeSet<CidrPrefix>,
        endpoints: &BTreeSet<IpAddr>,
    ) -> Result<()> {
        if addresses.len() > MAX_ENTRIES {
            return Err(Error::Invalid(HOST_ADDRESS_LIMIT));
        }
        if routes.len() > MAX_ENTRIES {
            return Err(Error::Invalid(HOST_ROUTE_LIMIT));
        }
        if endpoints.len() > MAX_ENTRIES {
            return Err(Error::Invalid(HOST_ENDPOINT_LIMIT));
        }
        Ok(())
    }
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
        .map_err(|_| Error::Invalid(HOST_CONFIG_OPEN))?;
    check_directory(&directory)?;
    for component in components {
        directory = open_at(
            &directory,
            component,
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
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
pub(super) fn executable(path: &Path) -> Result<File> {
    let (directory, name) = pin_parent(path, HOST_EXECUTABLE_PATH).map_err(executable_error)?;
    // The same flags as the document: no symlink is followed, nothing can block, and a privileged
    // parent never acquires a terminal from the path it is about to exec.
    let file = open_at(
        &directory,
        name,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY,
    )
    .map_err(executable_error)?;
    check_executable(&file)?;
    Ok(file)
}

/// The same refusal, named after the executable rather than the administrator document.
fn executable_error(error: Error) -> Error {
    match error {
        Error::Invalid(code) => Error::Invalid(match code {
            HOST_CONFIG_PATH => HOST_EXECUTABLE_PATH,
            HOST_CONFIG_SYMLINK => HOST_EXECUTABLE_SYMLINK,
            HOST_CONFIG_DIRECTORY => HOST_EXECUTABLE_DIRECTORY,
            HOST_CONFIG_OPEN => HOST_EXECUTABLE_OPEN,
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
        .map_err(|_| Error::Invalid(HOST_EXECUTABLE_OPEN))?;
    executable_shape(metadata.is_file(), metadata.uid(), metadata.mode())
}

/// The executable rules without a descriptor, so they are checkable without root.
fn executable_shape(is_file: bool, uid: u32, mode: u32) -> Result<()> {
    if !is_file {
        return Err(Error::Invalid(HOST_EXECUTABLE_NOT_FILE));
    }
    if uid != ROOT_UID {
        return Err(Error::Invalid(HOST_EXECUTABLE_OWNER));
    }
    if mode & SHARED_WRITE != 0 || mode & 0o111 == 0 {
        return Err(Error::Invalid(HOST_EXECUTABLE_MODE));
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

fn member_path(value: &str) -> Result<PathBuf> {
    let path = Path::new(value);
    canonical_components(path, HOST_MEMBER_CONFIG_PATH)?;
    Ok(path.to_path_buf())
}

/// Nobody may run the member as root, and `(uid_t) -1` is not a usable identity either.
fn runtime_id(value: u32, code: &'static str) -> Result<u32> {
    if (1..u32::MAX).contains(&value) {
        Ok(value)
    } else {
        Err(Error::Invalid(code))
    }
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
    if values.is_empty() || values.len() > MAX_PREFIXES {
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
fn open_at(directory: &File, name: &OsStr, flags: libc::c_int) -> Result<File> {
    let name = CString::new(name.as_bytes()).map_err(|_| Error::Invalid(HOST_CONFIG_PATH))?;
    // SAFETY: `directory` is a live descriptor, `name` is NUL-terminated and outlives the call,
    // and `flags` is a plain integer. On success the result is a new descriptor owned below.
    let descriptor = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
    if descriptor < 0 {
        let error = std::io::Error::last_os_error();
        return Err(match error.raw_os_error() {
            Some(libc::ELOOP) => Error::Invalid(HOST_CONFIG_SYMLINK),
            Some(libc::ENOTDIR) => Error::Invalid(HOST_CONFIG_DIRECTORY),
            Some(libc::ENAMETOOLONG) => Error::Invalid(HOST_CONFIG_PATH),
            _ => Error::Invalid(HOST_CONFIG_OPEN),
        });
    }
    // SAFETY: a non-negative openat result is a freshly created descriptor owned by this scope.
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(descriptor) }))
}

/// Every ancestor of the document must be a real directory that only root can change.
fn check_directory(directory: &File) -> Result<()> {
    let metadata = directory
        .metadata()
        .map_err(|_| Error::Invalid(HOST_CONFIG_OPEN))?;
    // O_PATH|O_NOFOLLOW on a link opens the link itself, so this is the link, not its target.
    if metadata.file_type().is_symlink() {
        return Err(Error::Invalid(HOST_CONFIG_SYMLINK));
    }
    if !metadata.is_dir() || metadata.uid() != ROOT_UID || metadata.mode() & SHARED_WRITE != 0 {
        return Err(Error::Invalid(HOST_CONFIG_DIRECTORY));
    }
    Ok(())
}

/// The document itself: a root-owned, exactly `0600`, bounded regular file.
fn check_file(file: &File) -> Result<()> {
    let metadata = file
        .metadata()
        .map_err(|_| Error::Invalid(HOST_CONFIG_OPEN))?;
    if !metadata.is_file() {
        return Err(Error::Invalid(HOST_CONFIG_NOT_FILE));
    }
    if metadata.uid() != ROOT_UID {
        return Err(Error::Invalid(HOST_CONFIG_OWNER));
    }
    if metadata.mode() & 0o7777 != CONFIG_MODE {
        return Err(Error::Invalid(HOST_CONFIG_MODE));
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
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Invalid(HOST_CONFIG_READ))?;
    if bytes.len() > MAX_BYTES {
        return Err(Error::Invalid(HOST_CONFIG_SIZE));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn document(member: &str, uid: u32, gid: u32, name: &str, prefixes: &[&str]) -> Vec<u8> {
        toml_edit::ser::to_string(&json!({
            "member_config": member,
            "runtime_uid": uid,
            "runtime_gid": gid,
            "tun_name": name,
            "allowed_prefixes": prefixes,
        }))
        .unwrap()
        .into_bytes()
    }

    fn standard() -> Vec<u8> {
        document(
            "/etc/bee/member.toml",
            1000,
            1000,
            "host_test0",
            &["10.64.0.0/16", "fd00::/8"],
        )
    }

    fn single(prefix: &str) -> Vec<u8> {
        document("/etc/bee/member.toml", 1000, 1000, "tun0", &[prefix])
    }

    fn code<T>(result: Result<T>) -> &'static str {
        match result {
            Ok(_) => "OK",
            Err(Error::Invalid(code)) => code,
            Err(_) => "OTHER",
        }
    }

    fn rejection(result: Result<()>) -> &'static str {
        code(result)
    }

    fn set(values: &[&str]) -> BTreeSet<IpAddr> {
        values.iter().map(|value| value.parse().unwrap()).collect()
    }

    #[test]
    fn the_document_is_strict_and_complete() {
        let config = Config::parse(&standard()).expect("a complete document parses");
        assert_eq!(config.member_config, PathBuf::from("/etc/bee/member.toml"));
        assert_eq!((config.runtime_uid, config.runtime_gid), (1000, 1000));
        assert_eq!(config.tun_name, "host_test0");
        assert_eq!(config.allowed_prefixes.len(), 2);
        let v4 = "10.64.7.9".parse().unwrap();
        assert!(config.allowed_prefixes[0].contains(v4));
        assert!(!config.allowed_prefixes[0].contains("10.65.0.1".parse().unwrap()));
        let v6 = "fd00::1".parse().unwrap();
        assert!(config.allowed_prefixes[1].contains(v6));
        assert!(!config.allowed_prefixes[1].contains("fc00::1".parse().unwrap()));

        let mut unknown: Value = crate::toml_config::value_tree(&standard()).unwrap();
        unknown["business_pid"] = json!(1);
        assert_eq!(
            code(Config::parse(
                toml_edit::ser::to_string(&unknown).unwrap().as_bytes()
            )),
            HOST_CONFIG_JSON
        );
        for invalid in [
            b"{}".as_slice(),
            br#"{"member_config":"/etc/bee/member.toml","runtime_uid":1000}"#.as_slice(),
            b"[]".as_slice(),
            b"".as_slice(),
        ] {
            assert_eq!(code(Config::parse(invalid)), HOST_CONFIG_JSON);
        }
        // A repeated field is refused by the derived struct decoder, never resolved by "last wins".
        let repeated = "runtime_uid = 1000\nruntime_uid = 1001\n";
        assert_eq!(code(Config::parse(repeated.as_bytes())), HOST_CONFIG_JSON);
        // A document above the unchanged 64 KiB ceiling is refused before parsing.
        let oversize = vec![b' '; MAX_BYTES + 1];
        let full = vec![b' '; MAX_BYTES];
        assert_eq!(code(Config::parse(&oversize)), HOST_CONFIG_SIZE);
        assert_eq!(code(Config::parse(&full)), HOST_CONFIG_JSON);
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
        for mark in [
            "-1",
            "4294967296",
            "'+1'",
            "' 1'",
            "'0x'",
            "'0xg'",
            "'1_0'",
            "true",
        ] {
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
        assert_eq!(
            code(Config::parse(&with_coexist(&[valid; 2]))),
            "HOST_COEXIST_PRIORITY"
        );
        assert_eq!(
            code(Config::parse(&with_coexist(&[valid; MAX_COEXIST + 1]))),
            "HOST_COEXIST_COUNT"
        );
        for field in ["to = '10.0.0.0/8'", "mask = 1"] {
            assert_eq!(
                code(Config::parse(&with_coexist(&[&format!(
                    "{valid}\n{field}"
                )]))),
                HOST_CONFIG_JSON
            );
        }
    }

    /// The standard document with one raw `tun_gso` fragment spliced in, so a type error or a
    /// repeated key is the only thing the parse can observe.
    fn with_gso(fragment: &str) -> Vec<u8> {
        format!(
            "tun_gso = {fragment}\n{}",
            String::from_utf8(standard()).unwrap()
        )
        .into_bytes()
    }

    #[test]
    fn gso_is_optional_and_defaults_to_auto() {
        assert_eq!(Config::parse(&standard()).unwrap().tun_gso, None);
        assert_eq!(
            Config::parse(&with_gso("true")).unwrap().tun_gso,
            Some(true)
        );
        assert_eq!(
            Config::parse(&with_gso("false")).unwrap().tun_gso,
            Some(false)
        );
        // Only a TOML boolean is accepted; nothing is coerced from a string or a number.
        for invalid in ["\"true\"", "1", "0", "null", "[]", "{}"] {
            assert_eq!(
                code(Config::parse(&with_gso(invalid))),
                HOST_CONFIG_JSON,
                "{invalid}"
            );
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
            assert_eq!(
                code(Config::parse(broken.as_bytes())),
                HOST_PREFIX_SCOPE,
                "{fragment}"
            );
            let unknown = format!("business_pid = 1\n{text}");
            assert_eq!(
                code(Config::parse(unknown.as_bytes())),
                HOST_CONFIG_JSON,
                "{fragment}"
            );
            let root = text.replace("runtime_uid = 1000", "runtime_uid = 0");
            assert_eq!(
                code(Config::parse(root.as_bytes())),
                HOST_RUNTIME_UID,
                "{fragment}"
            );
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
    fn the_runtime_identity_is_never_root() {
        let member = "/etc/bee/member.toml";
        assert_eq!(
            code(Config::parse(&document(
                member,
                0,
                1000,
                "tun0",
                &["10.0.0.0/8"]
            ))),
            HOST_RUNTIME_UID
        );
        assert_eq!(
            code(Config::parse(&document(
                member,
                1000,
                0,
                "tun0",
                &["10.0.0.0/8"]
            ))),
            HOST_RUNTIME_GID
        );
        for value in [0, u32::MAX] {
            assert_eq!(
                code(Config::parse(&document(
                    member,
                    value,
                    value,
                    "tun0",
                    &["10.0.0.0/8"]
                ))),
                HOST_RUNTIME_UID
            );
        }
        assert_eq!(
            code(Config::parse(&document(
                member,
                1,
                1,
                "tun0",
                &["10.0.0.0/8"]
            ))),
            "OK"
        );
        // Negative, fractional and string IDs never reach the field check.
        for invalid in ["-1", "1.5", "\"1000\""] {
            let body = String::from_utf8(standard())
                .unwrap()
                .replace("runtime_uid = 1000", &format!("runtime_uid = {invalid}"));
            assert_eq!(code(Config::parse(body.as_bytes())), HOST_CONFIG_JSON);
        }
    }

    #[test]
    fn the_interface_name_is_bounded_ascii() {
        for name in ["t", "tun0", "member_host-1", "0123456789abcde"] {
            assert_eq!(
                code(Config::parse(&document(
                    "/etc/bee/member.toml",
                    1000,
                    1000,
                    name,
                    &["10.0.0.0/8"]
                ))),
                "OK",
                "{name}"
            );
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
                code(Config::parse(&document(
                    "/etc/bee/member.toml",
                    1000,
                    1000,
                    name,
                    &["10.0.0.0/8"]
                ))),
                HOST_TUN_NAME,
                "{name}"
            );
        }
    }

    #[test]
    fn prefixes_are_parsed_private_and_disjoint() {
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
            assert_eq!(
                code(Config::parse(&single(prefix))),
                HOST_PREFIX_FORMAT,
                "{prefix}"
            );
        }
        for prefix in [
            "10.1.2.3/24",
            "172.16.5.7/12",
            "fd00::1/64",
            "fd42::6/32",
            // The parsed address does not sit on that boundary.
            "10.0.0.1/8",
        ] {
            assert_eq!(
                code(Config::parse(&single(prefix))),
                HOST_PREFIX_HOST_BITS,
                "{prefix}"
            );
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
            assert_eq!(
                code(Config::parse(&single(prefix))),
                HOST_PREFIX_SCOPE,
                "{prefix}"
            );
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
                code(Config::parse(&document(
                    "/etc/bee/member.toml",
                    1000,
                    1000,
                    "tun0",
                    &pair
                ))),
                HOST_PREFIX_OVERLAP,
                "{pair:?}"
            );
        }
        assert_eq!(
            code(Config::parse(&document(
                "/etc/bee/member.toml",
                1000,
                1000,
                "tun0",
                &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fd00::/8"]
            ))),
            "OK"
        );
    }

    #[test]
    fn the_prefix_count_is_bounded() {
        assert_eq!(
            code(Config::parse(&document(
                "/etc/bee/member.toml",
                1000,
                1000,
                "tun0",
                &[]
            ))),
            HOST_PREFIX_COUNT
        );
        let many: Vec<String> = (0..MAX_PREFIXES + 1)
            .map(|index| format!("10.{index}.0.0/16"))
            .collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(
            code(Config::parse(&document(
                "/etc/bee/member.toml",
                1000,
                1000,
                "tun0",
                &many
            ))),
            HOST_PREFIX_COUNT
        );
        let full: Vec<String> = (0..MAX_PREFIXES)
            .map(|index| format!("10.{index}.0.0/16"))
            .collect();
        let full: Vec<&str> = full.iter().map(String::as_str).collect();
        assert_eq!(
            code(Config::parse(&document(
                "/etc/bee/member.toml",
                1000,
                1000,
                "tun0",
                &full
            ))),
            "OK"
        );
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
        let addresses = counted(10, 64, MAX_ENTRIES);
        let route_set = routes(&counted(10, 64, MAX_ENTRIES));
        let endpoints = counted(198, 51, MAX_ENTRIES);
        assert!(
            config
                .check_addresses(&addresses, &no_routes, &empty)
                .is_ok()
        );
        assert!(config.check_addresses(&empty, &route_set, &empty).is_ok());
        assert!(
            config
                .check_addresses(&empty, &no_routes, &endpoints)
                .is_ok()
        );
        assert_eq!(
            rejection(config.check_addresses(
                &counted(10, 64, MAX_ENTRIES + 1),
                &no_routes,
                &empty
            )),
            HOST_ADDRESS_LIMIT
        );
        assert_eq!(
            rejection(config.check_addresses(
                &empty,
                &routes(&counted(10, 64, MAX_ENTRIES + 1)),
                &empty
            )),
            HOST_ROUTE_LIMIT
        );
        assert_eq!(
            rejection(config.check_addresses(
                &empty,
                &no_routes,
                &counted(198, 51, MAX_ENTRIES + 1)
            )),
            HOST_ENDPOINT_LIMIT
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
                .check_gateway(
                    &routes_of(&["10.64.9.9", "fd00::9"]),
                    &no_routes,
                    false,
                    &empty
                )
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
            HOST_ENDPOINT_CONFLICT
        );
        assert_eq!(
            rejection(config.check_gateway(
                &routes_of(&["fd00::9"]),
                &BTreeSet::new(),
                false,
                &endpoints
            )),
            HOST_ENDPOINT_CONFLICT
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
            HOST_FORWARD_LIMIT
        );
        // The bound still applies.
        let too_many: BTreeSet<CidrPrefix> = (0..=MAX_ENTRIES)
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
        assert_eq!(too_many.len(), MAX_ENTRIES + 1);
        assert_eq!(
            rejection(config.check_gateway(&no_routes, &too_many, true, &empty)),
            HOST_NAT_LIMIT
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
            rejection(config.check_gateway(
                &no_routes,
                &routes_of(&["10.99.0.0/16"]),
                true,
                &empty
            )),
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
            HOST_FORWARD_LIMIT
        );
        // An endpoint inside a masqueraded prefix is a conflict: the broad NAT prefix would
        // swallow this host's own real endpoint.
        assert_eq!(
            rejection(config.check_gateway(
                &no_routes,
                &routes_of(&["10.64.0.0/16"]),
                true,
                &set(&["10.64.3.9"])
            )),
            HOST_ENDPOINT_CONFLICT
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
            assert_eq!(
                code(executable(Path::new(path))),
                HOST_EXECUTABLE_PATH,
                "{path}"
            );
        }
        assert_eq!(
            code(executable(Path::new(OsStr::from_bytes(b"/mesh\0lab")))),
            HOST_EXECUTABLE_PATH
        );
        // Only a canonical path reaches the pin, and a missing entry is a refused open.
        let missing = code(executable(Path::new("/mesh-lab-absent-binary")));
        assert!(
            missing == HOST_EXECUTABLE_OPEN || missing == HOST_EXECUTABLE_DIRECTORY,
            "{missing}"
        );
    }

    #[test]
    fn the_executable_must_be_unreplaceable_by_non_root() {
        // Synthetic facts: a real 0755 root file cannot be created without root.
        assert_eq!(code(executable_shape(true, 0, 0o100755)), "OK");
        assert_eq!(code(executable_shape(true, 0, 0o100700)), "OK");
        assert_eq!(code(executable_shape(true, 0, 0o100550)), "OK");
        assert_eq!(
            code(executable_shape(false, 0, 0o100755)),
            HOST_EXECUTABLE_NOT_FILE
        );
        for uid in [1, 1000, u32::MAX] {
            assert_eq!(
                code(executable_shape(true, uid, 0o100755)),
                HOST_EXECUTABLE_OWNER,
                "{uid}"
            );
        }
        for mode in [0o100775, 0o100757, 0o100777, 0o100664, 0o100644] {
            assert_eq!(
                code(executable_shape(true, 0, mode)),
                HOST_EXECUTABLE_MODE,
                "{mode:o}"
            );
        }
        // Root's own mode is irrelevant: the document loader keeps its stricter 0600 rule.
        assert_eq!(CONFIG_MODE, 0o600);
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
            assert_eq!(
                code(Config::load(Path::new(path))),
                HOST_CONFIG_PATH,
                "{path}"
            );
        }
        let nul = Path::new(OsStr::from_bytes(b"/host\0.json"));
        assert_eq!(code(Config::load(nul)), HOST_CONFIG_PATH);
        // Only a canonical path reaches the pin, and a missing component is a refused open, not a
        // lexical refusal. A host whose `/` is not root-owned would report the directory rule.
        let missing = code(Config::load(Path::new(
            "/mesh-host-policy-absent/host.toml",
        )));
        assert!(
            missing == HOST_CONFIG_OPEN || missing == HOST_CONFIG_DIRECTORY,
            "{missing}"
        );
    }

    #[test]
    fn the_member_configuration_is_only_a_canonical_path() {
        for member in [
            "",
            "member.toml",
            "./member.toml",
            "/",
            "/etc/member.toml/",
            "/etc/./member.toml",
            "/etc/../etc/member.toml",
            "/etc//member.toml",
        ] {
            assert_eq!(
                code(Config::parse(&document(
                    member,
                    1000,
                    1000,
                    "tun0",
                    &["10.0.0.0/8"]
                ))),
                HOST_MEMBER_CONFIG_PATH,
                "{member}"
            );
        }
        assert!(
            Config::parse(&document(
                "/etc/bee/member.toml",
                1000,
                1000,
                "tun0",
                &["10.0.0.0/8"]
            ))
            .is_ok()
        );
    }
}
