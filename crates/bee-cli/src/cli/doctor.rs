//! 成员运行状态的只读检查。
mod target;

use anyhow::{Context, Result, anyhow, bail};
use bee_core::membership::{TICKET_LEN, Ticket};
use serde::Serialize;
use serde_json::Value;
#[cfg(test)]
use serde_json::json;
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::os::unix::fs::MetadataExt;
use std::{
    collections::BTreeSet,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};
const DEFAULT_PORT: u16 = 51830;

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum Level {
    Ok,
    Warning,
    Error,
}
#[derive(Serialize)]
struct Check {
    name: &'static str,
    status: Level,
    detail: String,
}
#[derive(Serialize)]
struct Report {
    schema: &'static str,
    checks: Vec<Check>,
    errors: usize,
    warnings: usize,
}

impl Report {
    fn new() -> Self {
        Self {
            schema: "bee.doctor.v1",
            checks: Vec::new(),
            errors: 0,
            warnings: 0,
        }
    }
    fn add(&mut self, name: &'static str, status: Level, detail: impl Into<String>) {
        match status {
            Level::Error => self.errors += 1,
            Level::Warning => self.warnings += 1,
            Level::Ok => {}
        }
        self.checks.push(Check {
            name,
            status,
            detail: detail.into(),
        });
    }
    fn result(&mut self, name: &'static str, result: Result<String>) {
        match result {
            Ok(detail) => self.add(name, Level::Ok, detail),
            Err(error) => self.add(name, Level::Error, format!("{error:#}")),
        }
    }
}

#[derive(Clone, Copy, PartialEq, clap::ValueEnum)]
enum Section {
    Version,
    Config,
    Ports,
    Governance,
    Connectivity,
    Dataplane,
    Firewall,
}

/// 只读检查成员配置与运行状态
#[derive(clap::Args)]
#[command(
    after_help = "请在成员运行账号下读取受保护的配置和材料。指定目标时只检查本机状态，不向目标发包。Windows 上除 version 外须用 --config 指定配置。"
)]
pub(super) struct Options {
    /// 目标 IP，须指定 TCP 或 UDP 端口
    #[arg(long, requires = "service", value_name = "IP")]
    target: Option<std::net::IpAddr>,
    /// 目标 TCP 端口
    #[arg(long, group = "service", requires = "target", value_name = "PORT", value_parser = port)]
    tcp: Option<std::num::NonZeroU16>,
    /// 目标 UDP 端口
    #[arg(long, group = "service", requires = "target", value_name = "PORT", value_parser = port)]
    udp: Option<std::num::NonZeroU16>,
    /// 成员配置文件
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,
    /// 从注册表读取指定实例的配置和控制入口
    #[cfg(target_os = "linux")]
    #[arg(long,conflicts_with_all=["socket","config"],value_name="NAME")]
    instance: Option<bee::network_registry::Instance>,
    /// 覆盖配置中的本地控制入口
    #[arg(long, requires = "config", value_name = "PATH")]
    socket: Option<PathBuf>,
    /// 只检查指定项目，目标模式仅支持 connectivity
    #[arg(long, value_enum)]
    only: Option<Section>,
    /// 输出 JSON
    #[arg(long)]
    json: bool,
}

fn port(value: &str) -> Result<std::num::NonZeroU16, &'static str> {
    value
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| value.parse().ok())
        .flatten()
        .ok_or("端口须为 1 到 65535 的十进制整数")
}

pub(super) fn run(options: Options) -> ExitCode {
    if options.target.is_some()
        && options
            .only
            .is_some_and(|section| section != Section::Connectivity)
    {
        eprintln!("DOCTOR_BAD_ARGUMENTS：指定目标时只能检查 connectivity");
        return super::bad_arguments();
    }
    let report = inspect(&options);
    if options.json {
        match serde_json::to_string(&report) {
            Ok(text) => println!("{text}"),
            Err(error) => {
                eprintln!("DOCTOR_JSON_FAILED: {error}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        for check in &report.checks {
            let mark = match check.status {
                Level::Ok => "✓",
                Level::Warning => "⚠",
                Level::Error => "✗",
            };
            println!("[{mark}] {:<16} {}", check.name, check.detail);
        }
        println!("\n{} 个错误，{} 个警告", report.errors, report.warnings);
    }
    if report.errors == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
fn selected(options: &Options, section: Section) -> bool {
    options.only.is_none_or(|only| only == section)
}

type Owner = u64;

fn read_file(path: &Path, owner: Option<Owner>, limit: u64) -> Result<(Vec<u8>, Owner)> {
    let (file, file_owner) =
        bee_local_config::open_readonly(path).with_context(|| path.display().to_string())?;
    #[cfg(target_os = "linux")]
    {
        let metadata = file
            .metadata()
            .with_context(|| path.display().to_string())?;
        if metadata.mode() & 0o077 != 0 || owner.is_some_and(|uid| uid != file_owner) {
            bail!("{}: 类型、属主或权限不符合要求", path.display());
        }
    }
    #[cfg(windows)]
    let _ = (file_owner, owner);
    let mut file = file;
    let metadata = file
        .metadata()
        .with_context(|| path.display().to_string())?;
    if metadata.len() > limit {
        bail!("{}: 文件过大", path.display());
    }
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .with_context(|| path.display().to_string())?;
    if bytes.len() as u64 > limit {
        bail!("{}: 文件过大", path.display());
    }
    #[cfg(target_os = "linux")]
    let owner = file_owner;
    #[cfg(windows)]
    let owner = 0;
    Ok((bytes, owner))
}
fn check_file(path: &Path, owner: Option<Owner>) -> Result<()> {
    let (file, file_owner) =
        bee_local_config::open_readonly(path).with_context(|| path.display().to_string())?;
    #[cfg(target_os = "linux")]
    {
        let metadata = file
            .metadata()
            .with_context(|| path.display().to_string())?;
        if !metadata.is_file()
            || metadata.mode() & 0o077 != 0
            || owner.is_some_and(|uid| uid != file_owner)
        {
            bail!("{}: 类型、属主或权限不符合要求", path.display());
        }
    }
    #[cfg(windows)]
    {
        let _ = (file_owner, owner);
        if !file
            .metadata()
            .with_context(|| path.display().to_string())?
            .is_file()
        {
            bail!("{}: 不是普通文件", path.display());
        }
    }
    Ok(())
}
fn load_config(path: &Path) -> Result<(Value, Owner)> {
    let (bytes, owner) = read_file(path, None, 64 * 1024)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| anyhow!("配置不是 UTF-8"))?;
    let value: Value = toml_edit::de::from_str(text).map_err(|_| anyhow!("配置不是有效 TOML"))?;
    if !value.is_object() {
        bail!("配置顶层不是表");
    }
    Ok((value, owner))
}
fn path_field<'a>(value: &'a Value, key: &str) -> Result<&'a Path> {
    let text = value
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("缺少或无效的 {key}"))?;
    Ok(Path::new(text))
}
fn check_state_dir(state: &Path, owner: Owner) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let metadata = fs::symlink_metadata(state).with_context(|| state.display().to_string())?;
        if !metadata.is_dir() || u64::from(metadata.uid()) != owner || metadata.mode() & 0o077 != 0
        {
            bail!("{}: 目录属主或权限不符合要求", state.display());
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        let _ = owner;
        bee_local_config::ProtectedDir::open(state).with_context(|| state.display().to_string())?;
        Ok(())
    }
}
fn material_checks(config: &Value, owner: Owner) -> Result<String> {
    let identity_path = path_field(config, "identity_file")?;
    let (identity, _) = read_file(identity_path, Some(owner), 132)?;
    if identity.len() != 132 {
        bail!("{}: 身份文件长度无效", identity_path.display());
    }
    read_file(
        path_field(config, "ticket_file")?,
        Some(owner),
        TICKET_LEN as u64,
    )?;
    let state = path_field(config, "state_dir")?;
    check_state_dir(state, owner)?;
    let management = path_field(
        config.get("management").unwrap_or(&Value::Null),
        "state_file",
    )?;
    check_file(management, Some(owner))?;
    Ok("身份、票据、状态目录和治理状态文件存在且权限符合要求".into())
}
fn ticket_check(
    config: &Value,
    owner: Owner,
    now: u64,
    status: Option<&bee::NodeStatus>,
) -> Result<String> {
    let path = path_field(config, "ticket_file")?;
    let (bytes, _) = read_file(path, Some(owner), TICKET_LEN as u64)?;
    let ticket = Ticket::decode(&bytes).context("成员票据无效")?;
    let roots = config
        .get("roots")
        .and_then(Value::as_array)
        .context("缺少 roots")?
        .iter()
        .map(|value| {
            let text = value.as_str().ok_or_else(|| anyhow!("无效的 roots"))?;
            bee_node::management_rpc::decode::<32>(text).map_err(|_| anyhow!("无效的 roots"))
        })
        .collect::<Result<Vec<_>>>()?;
    ticket
        .verify(ticket.claims.network, &roots, now)
        .context("成员票据验证失败")?;
    if ticket.claims.revoked {
        bail!("成员票据已撤销");
    }
    let matched = if let Some(status) = status {
        if status.node_id != bee_core::identity::node_id(&ticket.claims.subject)
            || status.network_id != ticket.claims.network
        {
            bail!("成员票据与运行中的成员身份或网络不一致");
        }
        "已核对运行中的身份和网络"
    } else {
        "未核对运行中的身份和网络"
    };
    let expiry = if ticket.claims.expires == u64::MAX {
        "无到期时间".into()
    } else {
        format!("到期 Unix 时间 {}", ticket.claims.expires)
    };
    Ok(format!("签名和有效期通过，{expiry}；{matched}"))
}
#[derive(Debug)]
enum ExpectedBind {
    Address { port: u16, address: SocketAddr },
    Interface { port: u16 },
}

fn expected_binds(config: &Value) -> Result<Vec<(Option<usize>, ExpectedBind)>> {
    let default = match config.get("listen_port") {
        None => DEFAULT_PORT,
        Some(value) => value
            .as_u64()
            .and_then(|v| u16::try_from(v).ok())
            .filter(|p| *p != 0)
            .context("无效的 listen_port")?,
    };
    let entries = match config.get("bind") {
        None => None,
        Some(value) => Some(value.as_array().ok_or_else(|| anyhow!("bind 必须是数组"))?),
    };
    if entries.is_none_or(Vec::is_empty) {
        return Ok(vec![(None, ExpectedBind::Interface { port: default })]);
    }
    let mut binds = Vec::new();
    for (index, entry) in entries.unwrap().iter().enumerate() {
        let text = entry.as_str().ok_or_else(|| anyhow!("无效的 bind 项"))?;
        let bind = if let Ok(address) = text.parse::<SocketAddr>() {
            ExpectedBind::Address {
                port: address.port(),
                address,
            }
        } else {
            if text.parse::<std::net::IpAddr>().is_ok() {
                bail!("bind 缺少端口");
            }
            let (name, port) = match text.rsplit_once(':') {
                Some((name, port)) => (
                    name,
                    port.parse::<u16>()
                        .ok()
                        .filter(|p| *p != 0)
                        .context("bind 端口无效")?,
                ),
                None => (text, default),
            };
            if name.is_empty()
                || name.len() > 15
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
            {
                bail!("bind 接口名无效");
            }
            ExpectedBind::Interface { port }
        };
        binds.push((Some(index), bind));
    }
    Ok(binds)
}

fn compare_ports(config: &Value, status: &Value) -> Result<(String, bool, bool)> {
    let declared = expected_binds(config)?;
    let waits = status
        .get("transport")
        .and_then(|transport| transport.get("waiting"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let waiting_all = waits.iter().any(|wait| wait.get("declaration").is_none());
    let waiting: BTreeSet<usize> = waits
        .iter()
        .filter_map(|wait| wait.get("declaration").and_then(Value::as_u64))
        .filter_map(|index| usize::try_from(index).ok())
        .collect();
    let active: Vec<&ExpectedBind> = declared
        .iter()
        .filter(|(index, _)| match index {
            None => !waiting_all,
            Some(index) => !waiting.contains(index),
        })
        .map(|(_, bind)| bind)
        .collect();
    let actual = status
        .get("bind")
        .and_then(Value::as_array)
        .context("运行状态缺少 bind")?
        .iter()
        .map(|value| {
            value
                .as_str()
                .and_then(|s| s.parse::<SocketAddr>().ok())
                .filter(|address| address.port() != 0)
                .ok_or_else(|| anyhow!("运行状态中的 bind 无效"))
        })
        .collect::<Result<BTreeSet<_>>>()?;
    let ports: BTreeSet<u16> = active
        .iter()
        .map(|bind| match bind {
            ExpectedBind::Address { port, .. } | ExpectedBind::Interface { port } => *port,
        })
        .collect();
    let addresses: BTreeSet<SocketAddr> = active
        .iter()
        .filter_map(|bind| match bind {
            ExpectedBind::Address { address, .. } => Some(*address),
            ExpectedBind::Interface { .. } => None,
        })
        .collect();
    let interface_ports: BTreeSet<u16> = active
        .iter()
        .filter_map(|bind| match bind {
            ExpectedBind::Interface { port } => Some(*port),
            ExpectedBind::Address { .. } => None,
        })
        .collect();
    let ephemeral = addresses
        .iter()
        .filter(|address| address.port() == 0)
        .copied()
        .collect::<BTreeSet<_>>();
    let without_port = |mut address: SocketAddr| {
        address.set_port(0);
        address
    };
    let mismatch = (!active.is_empty() && actual.is_empty())
        || addresses
            .iter()
            .filter(|address| address.port() != 0)
            .any(|address| !actual.contains(address))
        || ephemeral
            .iter()
            .any(|address| !actual.iter().any(|value| without_port(*value) == *address))
        || interface_ports
            .iter()
            .any(|port| !actual.iter().any(|address| address.port() == *port))
        || actual.iter().any(|address| {
            !addresses.contains(address)
                && !ephemeral.contains(&without_port(*address))
                && !ports.contains(&address.port())
        })
        || (interface_ports.is_empty() && !addresses.is_empty() && actual.len() != addresses.len());
    let waiting_note = waits
        .iter()
        .filter_map(|wait| {
            let reason = wait.get("reason").and_then(Value::as_str)?;
            let declaration = wait
                .get("declaration")
                .and_then(Value::as_u64)
                .map_or_else(|| "auto".to_owned(), |index| index.to_string());
            Some(format!("{declaration}:{reason}"))
        })
        .collect::<Vec<_>>()
        .join(", ");
    let message = if waiting_note.is_empty() {
        format!("配置端口 {ports:?}，运行中的监听 {actual:?}")
    } else {
        format!("配置端口 {ports:?}，运行中的监听 {actual:?}；等待 {waiting_note}")
    };
    if mismatch {
        bail!("{message}");
    }
    Ok((message, !interface_ports.is_empty(), !ephemeral.is_empty()))
}
/// 所有诊断项读取同一次 RPC 的结果，路径和治理扩展保留在原始响应中。
struct Status {
    node: bee::NodeStatus,
    platform: bee::PlatformStatus,
    details: Value,
}

fn node_status(socket: &Path, target: Option<&target::Target>) -> Result<Status> {
    #[cfg(target_os = "linux")]
    let target = target.map(|t| t.ip);
    #[cfg(windows)]
    let target = {
        let _ = target;
        None
    };
    let response = bee::Client::new(socket)
        .status_at(target)
        .map_err(|error| anyhow!("无法读取 {} 的运行状态，{error}", socket.display()))?;
    let details = serde_json::to_value(&response)
        .map_err(|_| anyhow!("{} 返回的运行状态格式无效", socket.display()))?;
    Ok(Status {
        node: response.node,
        platform: response.platform,
        details,
    })
}

fn legacy_status(socket: &Path) -> Result<Value> {
    let value = bee_node::control(socket, r#"{"op":"status"}"#)?;
    if value["event"] != "status" {
        bail!("运行状态响应无效");
    }
    Ok(value)
}

fn kernel_dataplane(status: &bee::PlatformStatus) -> Option<(Level, String)> {
    use crate::dataplane::Backend;
    let view = crate::dataplane::dataplane(status)?;
    let (role, limit) = match view.role {
        "endpoint" => ("端点", "。当前不接管 bee0，也不创建 TUN"),
        "relay" => ("中继", ""),
        _ => return Some((Level::Ok, "使用用户态数据面".into())),
    };
    Some(match view.backend {
        Backend::Userspace => (Level::Ok, format!("{role}按配置使用用户态数据面{limit}")),
        Backend::Fallback(code) => {
            let reason = match code {
                "DCO_FAMILY_NOT_FOUND" => {
                    "未找到 bee_dco 的 Generic Netlink family，请在客体内检查模块加载和签名信任"
                }
                "DCO_FEATURES_UNSUPPORTED" => {
                    "内核不支持所需的角色或地址族，请核对客体内加载的模块版本"
                }
                "DCO_PERMISSION_DENIED" => "系统拒绝内核能力查询，请核对成员进程权限",
                "DCO_CHECK_TIMEOUT" => "内核能力查询超时，请检查客体内核响应",
                _ => "未知原因",
            };

            let key = format!("kernel_{}", view.role);
            let selection = if view.requested == Some("auto") {
                "自动选择时"
            } else {
                ""
            };
            (
                Level::Warning,
                format!(
                    "{role}{selection}回退到用户态，{reason}（{code}）{limit}。排除原因后可通过 config.reload 重新提交 {key} = \"auto\""
                ),
            )
        }
        Backend::Unavailable(error) => (Level::Warning, format!("内核{role}状态查询失败，{error}")),
        Backend::Pending => (
            Level::Warning,
            format!("已选择内核{role}，当前未确认有效绑定，请核对成员授权、邻居握手和路径"),
        ),
        Backend::Endpoint(n) => (Level::Ok, format!("内核端点已生效，有效对端 {n} 个")),
        Backend::Relay => (Level::Ok, "内核中继已生效".into()),
    })
}

fn dataplane(status: &Status) -> (Level, String) {
    if let Some(result) = kernel_dataplane(&status.platform) {
        return result;
    }
    match status.details["mode"].as_str() {
        Some("userspace") => (
            Level::Ok,
            "Windows 成员按配置使用用户态数据面，不创建或接管 TUN".into(),
        ),
        Some("host") => match status.details.get("tun").and_then(Value::as_object) {
            Some(tun) => match tun.get("applied").filter(|value| value.is_object()) {
                Some(applied) => {
                    let name = tun.get("name").and_then(Value::as_str).unwrap_or("Wintun");
                    let version = applied.get("version").and_then(Value::as_u64).unwrap_or(0);
                    let generation = applied.get("generation").and_then(Value::as_u64).unwrap_or(0);
                    (
                        Level::Ok,
                        format!(
                            "Windows host 模式使用 Wintun {name}，已应用配置版本 {version}（设备代次 {generation}）"
                        ),
                    )
                }
                None => (
                    Level::Warning,
                    "Windows host 模式已创建 Wintun，但地址配置尚未确认生效；请核对成员地址转发视图和治理状态".into(),
                ),
            },
            None => (
                Level::Warning,
                "Windows host 模式未报告 Wintun 状态；请核对进程权限和成员配置".into(),
            ),
        },
        Some(mode) => (
            Level::Warning,
            format!("未知的数据面模式 {mode}"),
        ),
        None => (Level::Warning, "无法确定运行中的数据面模式".into()),
    }
}

fn peering_advice(reason: &str) -> &'static str {
    match reason {
        "PEERING_HANDSHAKE_TIMEOUT" => {
            "核对两端的握手日志、双向 UDP 和端口映射。使用域名时先看 peering_dns，网络恢复后等待自动重试"
        }
        "UNKNOWN_PEERING_HANDSHAKE" | "PEERING_HANDSHAKE_BUSY" => {
            "可能收到旧握手的迟到报文。等待本轮握手结束，若反复出现，核对两端是否频繁重启或改变公网地址和端口"
        }
        "PEERING_ENDPOINT_COLLISION" => {
            "检查地址冲突。核对目标 IP 和 UDP 端口是否与本机监听、本网邻居或其他跨网链路重复"
        }
        "PEERING_KEEPALIVE_TIMEOUT" | "BAD_PEERING_KEEPALIVE" => {
            "核对两端版本是否均支持签名保活，并检查双向 UDP 和 NAT 映射。会话超时后会重新握手"
        }
        "PEERING_GRANT_EXPIRED" => {
            "核对两端时钟和成员凭据有效期。检查自动续签服务，手工续签时更新 grant_file"
        }
        "PEERING_DELEGATION_EXPIRED" => "核对两端时钟和声明有效期。延长声明后重新观察并批准新版本",
        "PEERING_APPROVAL_REQUIRED" => {
            "核对声明摘要、观察文件和治理批准是否一致，检查成员是否已同步治理变更"
        }
        "PEERING_EXPORT_NOT_LOCAL" => {
            "启动时请等待静态地址确认。若持续出现，核对导出地址归属、地址冲突和过境许可"
        }
        "PEERING_IMPORT_NOT_GRANTED"
        | "PEERING_EXPORT_NOT_GRANTED"
        | "PEERING_GRANT_OUT_OF_SCOPE" => {
            "核对导入和导出地址是否在声明和成员凭据范围内。使用代发时还要检查过境许可的地址对、修订号和期限"
        }
        "PEERING_LOCAL_TICKET_DENIED" | "PEERING_REMOTE_TICKET_REVOKED" => {
            "核对两侧网关票据的网络、成员身份、有效期和撤销状态"
        }
        _ => "核对两侧配置的端点与当前外层地址",
    }
}

fn gateway_checks(report: &mut Report, mapping: &Value, context: &str) {
    let mtu = &mapping["pmtu"];
    if mtu.get("frame_budget") == Some(&Value::Null) {
        let socket = &mtu["socket"];
        report.add("peering_mtu", Level::Warning, format!(
            "{context} 出口 socket={socket} 无法发送跨网 DATA，UDP 载荷上限低于 1200 字节。用 bee member show 核对 local_max、peer_max 和 cap，检查出口网卡与中间隧道的 MTU。恢复后确认 budget 至少为 1200"
        ));
    } else if matches!(mtu["state"].as_str(), Some("error" | "disabled")) {
        report.add("peering_mtu", Level::Warning, format!(
            "{context} 基础帧探测未获确认。核对两端 UDP 收发、路径 MTU 和丢包。节点会自动重试，用 bee member show 查看 confirmed 和 event"
        ));
    }
    let keepalive = &mapping["keepalive"];
    if keepalive["remote_mtu_blocked"] == true {
        report.add("peering_mtu", Level::Warning, format!(
            "{context} 对端报告其发送方向无法承载最小 DATA 帧。请在对端用 bee member show 核对同一上下文的出口 MTU，恢复后等待下一次签名保活"
        ));
    }
    if keepalive["deprioritized"] == true {
        let detail = if keepalive["local_mtu_blocked"] == true
            || keepalive["remote_mtu_blocked"] == true
        {
            "直连帧预算不足，已降低直连优先级。核对代发网关的许可和防火墙，两端帧预算和保活均恢复后自动优先使用直连"
        } else {
            "直连保活连续未获应答，已降低直连优先级。核对双向 UDP、备用网关过境许可和两端防火墙，恢复应答后自动优先使用直连"
        };
        report.add(
            "peering_keepalive",
            Level::Warning,
            format!("{context} {detail}"),
        );
    }
    let Some(candidates) = mapping["gateway_candidates"].as_array() else {
        return;
    };
    let (level, selection) = match (
        mapping.get("selected_gateway"),
        mapping.get("selected_context"),
    ) {
        (Some(Value::String(gateway)), Some(Value::String(selected))) => {
            let usable = candidates.iter().any(|candidate| {
                candidate["gateway"].as_str() == Some(gateway)
                    && candidate["context"].as_str() == Some(selected)
                    && candidate["advertised"] == true
                    && candidate["path_ready"] == true
            });
            if usable {
                (
                    Level::Ok,
                    format!("成员已选网关 {gateway}，已选上下文 {selected}"),
                )
            } else {
                (
                    Level::Warning,
                    format!(
                        "已选网关 {gateway} 的上下文 {selected} 缺少有效公告或可用路径，请复查网关选择"
                    ),
                )
            }
        }
        (Some(Value::Null), Some(Value::Null)) => (
            Level::Warning,
            "成员未选中网关，请核对路径、成员权限和可达性公告".into(),
        ),
        _ => (Level::Warning, "成员未完整报告网关选择".into()),
    };
    let recovery = mapping["recovering_gateway"]
        .as_str()
        .map(|gateway| format!("。等待优先网关 {gateway} 再次发布可达性公告"))
        .unwrap_or_default();
    let candidates = candidates
        .iter()
        .map(|candidate| {
            let gateway = candidate["gateway"].as_str().unwrap_or("unknown");
            let context = candidate["context"].as_str().unwrap_or("unknown");
            let advertisement = match candidate["advertised"].as_bool() {
                Some(true) => "有效",
                Some(false) => "未见有效公告",
                None => "未报告",
            };
            let path = match candidate["path_ready"].as_bool() {
                Some(true) => "可用",
                Some(false) => "不可用，请检查到该网关的路径策略和邻居连接",
                None => "未报告",
            };
            format!(
                "网关 {gateway}，上下文 {context}，可达性公告 {advertisement}，本网业务路径 {path}"
            )
        })
        .collect::<Vec<_>>()
        .join(" / ");
    report.add(
        "peering_gateway",
        level,
        format!(
            "主网关上下文 {context}，{selection}{recovery}。候选（{candidates}）。\
             公告和成员选择不能证明业务已获授权，请按已选上下文核对两侧网关的会话和转发规则"
        ),
    );
}

fn inspect(options: &Options) -> Report {
    let mut report = Report::new();
    if options.target.is_none() && selected(options, Section::Version) {
        report.add("version", Level::Ok, super::version::SUMMARY);
    }
    if options.only == Some(Section::Version) {
        return report;
    }
    let path = match &options.config {
        Some(path) => path.clone(),
        None => {
            #[cfg(target_os = "linux")]
            {
                match bee::network_registry::resolve(options.instance.as_ref()) {
                    Ok(network) => network.member_config,
                    Err(error) => {
                        report.add(
                            "config",
                            Level::Error,
                            format!("{error}。也可用 --config 指定成员配置文件。"),
                        );
                        return report;
                    }
                }
            }
            #[cfg(windows)]
            {
                report.add(
                    "config",
                    Level::Error,
                    "缺少成员配置路径。请用 --config 指定成员配置文件。",
                );
                return report;
            }
        }
    };
    let (config, owner) = match load_config(&path) {
        Ok(config) => config,
        Err(error) => {
            report.add("config", Level::Error, format!("{error:#}"));
            return report;
        }
    };
    if options.target.is_none() && selected(options, Section::Config) {
        report.add(
            "config",
            Level::Ok,
            format!("{}：TOML 解析成功，未完整验证服务配置", path.display()),
        );
    }
    if options.only == Some(Section::Config) {
        return report;
    }
    let socket = options.socket.as_deref().or_else(|| {
        config
            .get("control_socket")
            .and_then(Value::as_str)
            .map(Path::new)
    });
    use bee_core::management::PacketProto;
    let target = options.target.map(|ip| {
        let (protocol, port) = match (options.tcp, options.udp) {
            (Some(port), None) => (PacketProto::Tcp, port),
            (None, Some(port)) => (PacketProto::Udp, port),
            _ => unreachable!("Clap 要求目标恰好指定一个端口"),
        };
        target::Target { ip, protocol, port }
    });
    let status = socket
        .context("缺少 control_socket；可用 --socket 指定")
        .and_then(|socket| node_status(socket, target.as_ref()));
    if let Some(target) = &target {
        target.inspect(&mut report, &config, status, socket);
        return report;
    }
    if selected(options, Section::Ports) {
        match status
            .as_ref()
            .map_err(|error| anyhow!("{error:#}"))
            .and_then(|s| compare_ports(&config, &s.details))
        {
            Ok((message, interface, ephemeral)) => {
                report.add("ports", Level::Ok, message);
                if interface {
                    report.add(
                        "bind_interface",
                        Level::Warning,
                        "接口声明仅比较端口，未核对监听地址所属接口",
                    );
                }
                if ephemeral {
                    report.add(
                        "bind_ephemeral",
                        Level::Warning,
                        "端口 0 由系统分配；已核对 IP，无法与固定端口比较",
                    );
                }
            }
            Err(error) => report.add("ports", Level::Error, format!("{error:#}")),
        }
    }
    if selected(options, Section::Governance) {
        report.result("materials", material_checks(&config, owner));
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|v| v.as_secs())
            .map_err(|error| anyhow!("{error}"));
        let ticket = match &now {
            Ok(now) => ticket_check(&config, owner, *now, status.as_ref().ok().map(|s| &s.node)),
            Err(error) => Err(anyhow!("{error:#}")),
        };
        report.result("ticket", ticket);
        match &status {
            Ok(Status {
                node,
                details: value,
                ..
            }) if value.get("management").is_none_or(Value::is_null) => {
                let (level, detail) = if node.management_ready {
                    (
                        Level::Warning,
                        "运行状态未报告治理视图，无法核对治理头；本机报告 management_ready=true",
                    )
                } else {
                    (
                        Level::Error,
                        "运行状态未报告治理视图，且本机报告 management_ready=false；请核对治理状态和启动配置",
                    )
                };
                report.add("governance", level, detail);
            }
            Ok(Status {
                node,
                details: value,
                ..
            }) if value["management"]["enabled"] == true
                && node.management_ready
                && value["head"]["seq"]
                    .as_str()
                    .and_then(|sequence| sequence.parse::<u64>().ok())
                    .is_some() =>
            {
                report.add(
                    "governance",
                    Level::Ok,
                    format!(
                        "本机运行视图 head {}；未核对远端或重新读取治理链",
                        value["head"]["seq"].as_str().unwrap_or("?")
                    ),
                );
            }
            Ok(Status { details: value, .. }) => report.add(
                "governance",
                Level::Error,
                format!("治理运行视图不可用: {}", value["management"]),
            ),
            Err(error) => report.add(
                "governance",
                Level::Error,
                format!("无法读取运行中的治理视图: {error:#}"),
            ),
        }
        if let (Ok(Status { details: value, .. }), Ok(now)) = (&status, now) {
            if value.get("peering").is_none() {
                if config.get("peering").is_some() || config.get("peering_dynamic").is_some() {
                    report.add(
                        "peering",
                        Level::Warning,
                        "配置了跨网连接，运行状态未报告声明",
                    );
                }
            } else if let Some(mappings) = value["peering"]["mappings"].as_array() {
                if mappings.is_empty()
                    && (config.get("peering").is_some() || config.get("peering_dynamic").is_some())
                {
                    report.add(
                        "peering",
                        Level::Warning,
                        "配置了跨网连接，运行状态未报告声明",
                    );
                }
                for mapping in mappings {
                    // 静态网关和经本网成员转发的路由没有动态声明。
                    if mapping["control"].is_object() || mapping["handshake"] == "not_applicable" {
                        continue;
                    }
                    let context = mapping["context"].as_str().unwrap_or("unknown");
                    if !mapping["declaration"].is_object() {
                        report.add(
                            "peering",
                            Level::Warning,
                            format!("{context} 未报告跨网声明，无法判断有效期"),
                        );
                        continue;
                    }
                    let declaration = &mapping["declaration"];
                    for (field, label, advice) in [
                        (
                            "local_expires",
                            "本网成员凭据",
                            "核对续签服务或更新 grant_file",
                        ),
                        (
                            "remote_expires",
                            "对端导出声明",
                            "核对对端声明版本和治理批准",
                        ),
                        (
                            "local_declaration_expires",
                            "本网导出声明",
                            "核对 renewal 中的声明和治理批准",
                        ),
                    ] {
                        if field == "local_declaration_expires"
                            && declaration["auto_renew"] == false
                        {
                            continue;
                        }
                        match declaration[field].as_u64() {
                            Some(expires) if expires <= now => report.add(
                                "peering",
                                Level::Error,
                                format!("{context} {label} 已过期 ({field}={expires})。{advice}"),
                            ),
                            None => report.add(
                                "peering",
                                Level::Warning,
                                format!("{context} 缺少 {field}，无法判断有效期"),
                            ),
                            _ => {}
                        }
                    }
                }
            } else {
                report.add("peering", Level::Warning, "运行状态不包含跨网声明视图");
            }
        }
    }
    if selected(options, Section::Dataplane) {
        let (level, detail) = match &status {
            Ok(status) => dataplane(status),
            Err(error) => (Level::Error, format!("{error:#}")),
        };
        report.add("dataplane", level, detail);
    }
    let status = status.map(|status| status.details);
    if selected(options, Section::Connectivity) {
        match &status {
            Ok(value) => {
                for mapping in value["peering"]["mappings"]
                    .as_array()
                    .into_iter()
                    .flatten()
                {
                    let context = mapping["context"].as_str().unwrap_or("unknown");
                    if let Some(dns) = mapping.get("dns") {
                        let (level, detail) = match dns["state"].as_str() {
                            Some("ready") => (
                                Level::Ok,
                                format!(
                                    "有 {} 个 DNS 拨号候选，是否建立会话请看握手状态",
                                    dns["candidates"]
                                ),
                            ),
                            Some("pending") => (
                                Level::Warning,
                                "正在等待首次域名解析结果，请稍后复查".into(),
                            ),
                            Some("unavailable") => (
                                Level::Warning,
                                "没有有效的域名解析结果，请核对系统解析器和域名记录".into(),
                            ),
                            Some("filtered") => (
                                Level::Warning,
                                "解析地址全部被过滤，请检查地址冲突和 UDP 传输策略".into(),
                            ),
                            _ => (Level::Warning, "域名解析状态未知".into()),
                        };
                        report.add("peering_dns", level, format!("{context} {detail}"));
                    }
                    gateway_checks(&mut report, mapping, context);
                    let transit = &mapping["transit"];
                    if let Some(count) = transit["withdrawn"].as_u64().filter(|&n| n > 0) {
                        let revoked = transit["root_revoked"].as_u64().unwrap_or(0);
                        report.add("peering_transit", Level::Warning, format!(
                            "{context} 有 {count} 份过境许可已停用，其中 {revoked} 份有治理根撤销证明。若需恢复，请确认新的治理批准修订号并重新签发和部署许可"
                        ));
                    }
                    if let Some(count) = transit["expired"].as_u64().filter(|&n| n > 0) {
                        report.add("peering_transit", Level::Error, format!(
                            "{context} 有 {count} 份过境许可已过期。请核对治理批准，用 bee peering transit-issue 重新签发并部署到两端"
                        ));
                    }
                    if let Some(count) = transit["pending_ack"].as_u64().filter(|&n| n > 0) {
                        report.add("peering_transit", Level::Warning, format!(
                            "{context} 有 {count} 份过境许可待对端确认。下次保活会重发，若持续未确认，请核对跨网会话和两端配置的许可范围与修订号"
                        ));
                    }
                    let handshake = mapping["handshake"].as_str().unwrap_or("unknown");
                    match handshake {
                        "not_applicable" if config.get("peering_dynamic").is_some() => {
                            let gateway = mapping["local_gateway"].as_str().unwrap_or("unknown");
                            report.add("peering_gateway", Level::Ok, format!(
                                "{context} 已安装经本网网关 {gateway} 的备用路由。直连正常时优先，代发是否可用还需核对网关的过境许可和防火墙"
                            ));
                        }
                        "not_applicable" => continue,
                        "established" => report.add(
                            "peering_handshake",
                            Level::Ok,
                            format!("{context} 已建立跨网会话，业务收发需另行验证"),
                        ),
                        _ => {
                            let reason = mapping["last_rejection"].as_str().unwrap_or("暂无");
                            let advice = peering_advice(reason);
                            report.add("peering_handshake", Level::Warning, format!("{context} 握手状态 {handshake}，最近拒绝原因 {reason}。{advice}"));
                        }
                    }
                }
                let dht = value
                    .get("connectivity_summary")
                    .and_then(|summary| summary.get("dht"));
                match dht {
                    Some(dht) if dht["enabled"] == true => report.add(
                        "dht",
                        Level::Warning,
                        format!(
                            "已启用，最近错误 {}；运行状态不报告 bootstrap 是否成功",
                            dht["last_error"]
                        ),
                    ),
                    Some(_) => report.add(
                        "dht",
                        Level::Warning,
                        "未启用或状态不可用；无法验证 DHT bootstrap",
                    ),
                    None => report.add(
                        "dht",
                        Level::Warning,
                        "运行状态未报告 DHT 状态；无法验证 DHT bootstrap",
                    ),
                }
                let empty_bootstraps = config
                    .get("bootstraps")
                    .and_then(Value::as_array)
                    .is_some_and(Vec::is_empty);
                if empty_bootstraps && dht.is_none_or(|dht| dht["enabled"] != true) {
                    report.add(
                        "bootstrap",
                        Level::Warning,
                        "bootstraps 为空且 DHT 未启用；请确认是否存在其他发现方式",
                    );
                } else {
                    report.add(
                        "bootstrap",
                        Level::Warning,
                        "未主动探测 bootstrap；UDP 端口不能通过普通连接判断可达性",
                    );
                }
                match socket.map(legacy_status).transpose() {
                    Ok(Some(legacy)) => {
                        if let Some(peers) = legacy["diagnostics"]["reachable"].as_array() {
                            let reachable = peers
                                .iter()
                                .filter(|peer| peer["active_paths"].as_u64().is_some_and(|n| n > 0))
                                .count();
                            let unavailable = peers
                                .iter()
                                .filter(|peer| peer["active_paths"].as_u64() == Some(0))
                                .map(|peer| peer["peer"].as_str().unwrap_or("unknown"))
                                .collect::<Vec<_>>();
                            let unknown = peers
                                .iter()
                                .filter(|peer| peer["active_paths"].as_u64().is_none())
                                .count();
                            let level = if unavailable.is_empty() && unknown == 0 {
                                Level::Ok
                            } else {
                                Level::Warning
                            };
                            report.add(
                                "peers",
                                level,
                                format!(
                                    "本机已有活动路径 {reachable}/{}；无活动路径 {unavailable:?}；状态未知 {unknown}",
                                    peers.len()
                                ),
                            );
                        } else {
                            report.add("peers", Level::Warning, "运行状态不包含 peer 路径");
                        }
                    }
                    Ok(None) => report.add("peers", Level::Warning, "缺少控制入口"),
                    Err(error) => report.add(
                        "peers",
                        Level::Warning,
                        format!("无法读取 peer 路径: {error}"),
                    ),
                }
            }
            Err(error) => report.add("connectivity", Level::Error, format!("{error:#}")),
        }
    }
    if selected(options, Section::Firewall) {
        let external = status
            .as_ref()
            .ok()
            .and_then(|s| s["connectivity_summary"]["stun"].as_array())
            .map(|samples| {
                samples
                    .iter()
                    .filter_map(|entry| entry["external"].as_str())
                    .collect::<BTreeSet<_>>()
            })
            .unwrap_or_default();
        let binds = status
            .as_ref()
            .ok()
            .map(|s| s["bind"].to_string())
            .unwrap_or_else(|| "未知".into());
        report.add(
            "firewall",
            Level::Warning,
            format!("监听 {binds}，STUN 观测 {external:?}。请核对外层 UDP 可达性和宿主对 Bee 虚拟接口的入站规则"),
        );
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ports_match_and_mismatch() {
        let config = json!({"bind":["192.0.2.1:47822"]});
        let waiting = json!({"bind":[],"transport":{"state":"offline","waiting":[{"declaration":0,"reason":"BIND_ADDRESS_UNAVAILABLE"}]}});
        let (message, _, _) = compare_ports(&config, &waiting).unwrap();
        assert!(message.contains("等待 0:BIND_ADDRESS_UNAVAILABLE"));
        let partial = json!({"bind":["192.0.2.2:47822"],"transport":{"state":"partial","waiting":[{"declaration":0,"reason":"BIND_ADDRESS_UNAVAILABLE"}]}});
        assert!(
            compare_ports(
                &json!({"bind":["192.0.2.1:47822", "192.0.2.2:47822"]}),
                &partial
            )
            .is_ok()
        );
        let automatic = json!({"bind":[],"transport":{"state":"offline","waiting":[{"reason":"BIND_AUTO_EMPTY"}]}});
        assert!(compare_ports(&json!({}), &automatic).is_ok());
        assert!(compare_ports(&config, &json!({"bind":["192.0.2.1:47822"]})).is_ok());
        assert!(compare_ports(&config, &json!({"bind":["192.0.2.1:47823"]})).is_err());
        assert!(compare_ports(&config, &json!({"bind":["192.0.2.2:47822"]})).is_err());
        assert!(
            compare_ports(
                &config,
                &json!({"bind":["192.0.2.1:47822", "192.0.2.2:47822"]})
            )
            .is_err()
        );
        let ephemeral = json!({"bind":["127.0.0.1:0"]});
        assert!(
            compare_ports(&ephemeral, &json!({"bind":["127.0.0.1:47822"]}))
                .unwrap()
                .2
        );
        assert!(compare_ports(&ephemeral, &json!({"bind":["127.0.0.2:47822"]})).is_err());
        assert!(compare_ports(&ephemeral, &json!({"bind":["127.0.0.1:0"]})).is_err());
        assert!(
            compare_ports(
                &ephemeral,
                &json!({"bind":["127.0.0.1:47822", "127.0.0.1:47823"]})
            )
            .is_err()
        );
        let interface = json!({"bind":["eth0"],"listen_port":47822});
        assert!(
            compare_ports(&interface, &json!({"bind":["192.0.2.1:47822"]}))
                .unwrap()
                .1
        );
    }
    #[test]
    fn missing_material_is_an_error() {
        let config = json!({"identity_file":"/nonexistent/bee-doctor-identity"});
        let owner = 0;
        assert!(material_checks(&config, owner).is_err());
    }
    #[test]
    fn json_schema_is_stable() {
        let mut report = Report::new();
        report.add("ports", Level::Error, "mismatch");
        report.add("firewall", Level::Warning, "verify manually");
        assert_eq!(
            serde_json::to_value(report).unwrap(),
            json!({"schema":"bee.doctor.v1","checks":[{"name":"ports","status":"error","detail":"mismatch"},{"name":"firewall","status":"warning","detail":"verify manually"}],"errors":1,"warnings":1})
        );
    }
}
