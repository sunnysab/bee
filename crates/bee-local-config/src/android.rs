//! Android 成员运行时的配置解析。
//!
//! 这里刻意不复用 `service::member_config`：那套解析器紧跟在治理状态、业务命名空间与宿主
//! 交接之后，Android 上这些字段都不存在。复用会要求把不存在的概念也解析一遍，等于伪造。
//!
//! 纯解析与判定不依赖平台，因此在宿主测试轮次也会编译并执行；真正建节点与线程的部分留在
//! `bee-node`，只在 Android 目标上存在。

use bee_core::RpcFailure;
use bee_core::{DecodeError, Error, Result};
#[cfg(any(
    target_os = "android",
    all(target_os = "linux", any(test, feature = "test-harness"))
))]
use std::{
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};
use std::{net::SocketAddr, path::PathBuf};

/// 配置上限；与 `service::member_config` 的同类边界保持同一量级。
#[cfg(any(
    target_os = "android",
    all(target_os = "linux", any(test, feature = "test-harness"))
))]
pub const MAX_CONFIG_BYTES: usize = 64 * 1024;
/// 静态邻居上限，与监听地址上限同源。
pub const MAX_NEIGHBORS: usize = bee_core::transport::MAX_BIND_ADDRESSES;
/// 每个邻居的候选端点上限。
pub const MAX_ENDPOINTS: usize = bee_core::transport::MAX_NEIGHBOR_ENDPOINTS;

/// 一次性配置：只有建出静态成员所需的字段。
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// 本机私钥文件，权限必须只对本 UID 开放。
    pub identity_file: PathBuf,
    /// 本机票据（163 字节）。
    pub ticket_file: PathBuf,
    /// 1–4 个受信 Authority 公钥，32 字节小写十六进制。
    pub roots: Vec<String>,
    /// 状态目录；序号日志写在这里。
    pub state_dir: PathBuf,
    /// 1–4 个 `IP:PORT` 监听项。Android 不做接口枚举，因此只接受字面地址。
    pub bind: Vec<String>,
    /// 是否允许创建缺失的序号日志；首次启动为 `true`。
    #[serde(default)]
    pub initialize: bool,
    /// 静态成员：直接邻居的票据与候选端点。
    #[serde(default)]
    pub bootstraps: Vec<Bootstrap>,
    /// 静态路由：经哪个直接邻居到达哪个成员。中继必须靠它，因为 Android 没有控制器。
    #[serde(default)]
    pub routes: Vec<Route>,
    /// Root-signed offline governance and the realm used to authorize addresses.
    pub management: Management,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Management {
    pub snapshot_file: PathBuf,
    pub root: String,
    pub epoch: u64,
    pub realm: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bootstrap {
    pub ticket_file: PathBuf,
    pub endpoints: Vec<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    /// 目的成员的 NodeID，32 字节小写十六进制。
    pub node: String,
    /// 下一跳成员的 NodeID，必须同时是一个已配置的邻居。
    pub next: String,
}

fn invalid(field: &'static str, reason: &'static str) -> Error {
    DecodeError::InvalidValue { field, reason }.into()
}

/// Parse and validate all configuration constraints that do not require device files.
pub fn parse(bytes: &[u8]) -> Result<Config> {
    let config: Config = crate::toml_config::deserialize(bytes)
        .map_err(|_| invalid("android configuration", "invalid TOML document or fields"))?;
    addresses(&config.bind)?;
    let roots = config
        .roots
        .iter()
        .map(|root| hex32(root))
        .collect::<Result<Vec<_>>>()?;
    let root = hex32(&config.management.root)?;
    if !roots.contains(&root) {
        return Err(Error::Rpc(RpcFailure::UnknownAuthority));
    }
    bee_core::membership::Members::new(bee_core::identity::network_id(&root), roots)?;
    realm(&config.management.realm)?;
    if config.bootstraps.len() > MAX_NEIGHBORS {
        return Err(invalid("bootstraps", "too many neighbors"));
    }
    for bootstrap in &config.bootstraps {
        endpoints(&bootstrap.endpoints)?;
    }
    for route in &config.routes {
        if hex32(&route.node)? == hex32(&route.next)? {
            return Err(invalid("routes", "destination and next hop must differ"));
        }
    }
    Ok(config)
}

#[cfg(any(
    target_os = "android",
    all(target_os = "linux", any(test, feature = "test-harness"))
))]
pub fn load(path: &Path) -> Result<Config> {
    let bytes = protected(path, MAX_CONFIG_BYTES)?;
    parse(&bytes)
}

/// 读取一份只对本 UID 开放、非符号链接的普通文件。
#[cfg(any(
    target_os = "android",
    all(target_os = "linux", any(test, feature = "test-harness"))
))]
pub fn protected(path: &Path, max: usize) -> Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    // SAFETY: geteuid 只读取本进程的有效 UID，不接收指针。
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.len() > max as u64
    {
        return Err(invalid(
            "android configuration file",
            "not a protected regular file or exceeds the size limit",
        ));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(invalid(
            "android configuration file",
            "file exceeds the size limit",
        ));
    }
    Ok(bytes)
}

pub fn hex32(text: &str) -> Result<[u8; 32]> {
    if text.len() != 64 || !text.is_ascii() {
        return Err(invalid("node ID", "expected 32 hexadecimal bytes"));
    }
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)
            .map_err(|_| invalid("node ID", "expected 32 hexadecimal bytes"))?;
    }
    Ok(out)
}

pub fn realm(text: &str) -> Result<bee_core::management::RealmId> {
    text.parse()
        .map_err(|_| invalid("realm ID", "invalid identifier"))
}

#[cfg(any(
    target_os = "android",
    all(target_os = "linux", any(test, feature = "test-harness"))
))]
pub fn read_ticket(path: &Path) -> Result<bee_core::membership::Ticket> {
    bee_core::membership::Ticket::decode(&protected(path, bee_core::membership::TICKET_LEN)?)
}

/// 解析监听项。Android 不做接口枚举，因此只接受字面单播地址；端口 0 由内核选择，是合法的。
pub fn addresses(fields: &[String]) -> Result<Vec<SocketAddr>> {
    if fields.is_empty() || fields.len() > 4 {
        return Err(invalid(
            "bind addresses",
            "expected one to four distinct unicast socket addresses",
        ));
    }
    let mut out = Vec::with_capacity(fields.len());
    for field in fields {
        let address: SocketAddr = field
            .parse()
            .map_err(|_| invalid("bind addresses", "invalid socket address"))?;
        if !bee_core::transport::is_unicast_ip(address.ip()) || out.contains(&address) {
            return Err(invalid(
                "bind addresses",
                "expected one to four distinct unicast socket addresses",
            ));
        }
        out.push(address);
    }
    Ok(out)
}

/// 解析一个邻居的候选端点：每个都必须是单播目标（非通配、非零端口）。
pub fn endpoints(fields: &[String]) -> Result<Vec<SocketAddr>> {
    if fields.is_empty() || fields.len() > MAX_ENDPOINTS {
        return Err(invalid(
            "bootstrap endpoints",
            "expected a bounded list of unicast targets",
        ));
    }
    let mut out = Vec::with_capacity(fields.len());
    for field in fields {
        let address: SocketAddr = field
            .parse()
            .map_err(|_| invalid("bootstrap endpoints", "invalid socket address"))?;
        if !bee_core::transport::is_unicast_target(address) {
            return Err(invalid(
                "bootstrap endpoints",
                "expected a bounded list of unicast targets",
            ));
        }
        out.push(address);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_ids_reject_everything_but_thirty_two_lowercase_bytes() {
        assert!(hex32(&"ab".repeat(32)).is_ok());
        for bad in [
            "",
            "ab",
            &"ab".repeat(31),
            &"ab".repeat(33),
            &"zz".repeat(32),
            &format!("aé{}", "a".repeat(61)),
        ] {
            assert!(matches!(
                hex32(bad),
                Err(Error::Decode(DecodeError::InvalidValue {
                    field: "node ID",
                    ..
                }))
            ));
        }
    }

    #[test]
    fn bind_entries_are_literal_unicast_pairs_only() {
        // 与 `member_config` 的字面绑定规则一致：监听项必须是具体单播地址，通配被拒绝。
        assert_eq!(
            addresses(&["192.0.2.9:51830".to_owned()]).unwrap()[0].port(),
            51830
        );
        for bad in [
            vec!["eth0:51830".to_owned()],
            // 与 Linux 的字面绑定规则一致：通配不是具体地址，端口 0 也不是具体端口。
            vec!["0.0.0.0:51830".to_owned()],
            vec!["224.0.0.1:51830".to_owned()],
            vec!["255.255.255.255:51830".to_owned()],
            vec!["1.2.3.4:1".to_owned(), "1.2.3.4:1".to_owned()],
            Vec::new(),
        ] {
            assert!(matches!(
                addresses(&bad),
                Err(Error::Decode(DecodeError::InvalidValue {
                    field: "bind addresses",
                    ..
                }))
            ));
        }
    }

    #[test]
    fn peer_endpoints_must_be_unicast_targets() {
        assert_eq!(endpoints(&["192.0.2.7:51830".to_owned()]).unwrap().len(), 1);
        for bad in [
            vec!["192.0.2.7:0".to_owned()],
            vec!["0.0.0.0:51830".to_owned()],
            vec!["239.1.2.3:51830".to_owned()],
            vec!["[::]:51830".to_owned()],
            Vec::new(),
        ] {
            assert!(matches!(
                endpoints(&bad),
                Err(Error::Decode(DecodeError::InvalidValue {
                    field: "bootstrap endpoints",
                    ..
                }))
            ));
        }
    }

    /// 一次完整解析要读到每一个字段：这份测试同时是「字段没有被悄悄忽略」的证据。
    #[test]
    fn a_full_config_round_trips_every_declared_field() {
        let text = r#"
identity_file = "/a/id"
ticket_file = "/a/ticket"
roots = ["aa", "bb"]
state_dir = "/a/state"
bind = ["192.0.2.9:51830"]
initialize = true

[management]
snapshot_file = "/a/governance.snap"
root = "aa"
epoch = 1
realm = "bb"

[[bootstraps]]
ticket_file = "/a/peer.ticket"
endpoints = ["192.0.2.8:51830"]

[[routes]]
node = "cc"
next = "dd"
"#;
        let config: Config = crate::toml_config::deserialize(text.as_bytes()).unwrap();
        assert_eq!(
            config.management.snapshot_file,
            PathBuf::from("/a/governance.snap")
        );
        assert_eq!(config.management.root, "aa");
        assert_eq!(config.management.epoch, 1);
        assert_eq!(config.management.realm, "bb");
        assert_eq!(config.identity_file, PathBuf::from("/a/id"));
        assert_eq!(config.ticket_file, PathBuf::from("/a/ticket"));
        assert_eq!(config.roots, ["aa", "bb"]);
        assert_eq!(config.state_dir, PathBuf::from("/a/state"));
        assert_eq!(config.bind, ["192.0.2.9:51830"]);
        assert!(config.initialize);
        assert_eq!(config.bootstraps.len(), 1);
        assert_eq!(
            config.bootstraps[0].ticket_file,
            PathBuf::from("/a/peer.ticket")
        );
        assert_eq!(config.bootstraps[0].endpoints, ["192.0.2.8:51830"]);
        assert_eq!(config.routes.len(), 1);
        assert_eq!(
            (
                config.routes[0].node.as_str(),
                config.routes[0].next.as_str()
            ),
            ("cc", "dd")
        );
        assert_eq!(
            endpoints(&config.bootstraps[0].endpoints).unwrap()[0].port(),
            51830
        );
        assert!(matches!(
            hex32(&config.routes[0].node),
            Err(Error::Decode(DecodeError::InvalidValue {
                field: "node ID",
                ..
            }))
        ));
    }

    #[test]
    fn config_rejects_unknown_and_missing_fields() {
        let good = r#"
identity_file = "/a/id"
ticket_file = "/a/ticket"
roots = ["aa"]
state_dir = "/a/state"
bind = ["192.0.2.9:51830"]
[management]
snapshot_file="/a/governance.snap"
root="aa"
epoch=1
realm="bb"
"#;
        assert!(toml_config_ok(good));
        for bad in [
            // unknown field
            r#"identity_file="/a/i"
ticket_file="/a/t"
roots=["aa"]
state_dir="/a/s"
bind=["0.0.0.0:1"]
unknown=1"#,
            // missing bind
            r#"identity_file="/a/i"
ticket_file="/a/t"
roots=["aa"]
state_dir="/a/s""#,
        ] {
            assert!(!toml_config_ok(bad), "{bad}");
        }
    }

    fn toml_config_ok(text: &str) -> bool {
        crate::toml_config::deserialize::<Config>(text.as_bytes()).is_ok()
    }
}
