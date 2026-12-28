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
fn hex_bytes(bytes: &[u8]) -> String {
    bee_core::encoding::hex(bytes)
}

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
    after_help = "受保护的配置和材料只能由授权账号读取；无法读取时可通过授权的控制入口检查运行状态。指定目标时不向目标发包。"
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
    #[arg(long, conflicts_with_all = ["socket", "config"], value_name = "NAME")]
    instance: Option<bee::network_registry::Instance>,
    /// 覆盖配置中的本地控制入口
    #[arg(long, conflicts_with = "instance", value_name = "PATH")]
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
    if options.target.is_some() && options.only.is_some_and(|section| section != Section::Connectivity) {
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
    let (file, file_owner) = bee_local_config::open_readonly(path).with_context(|| path.display().to_string())?;
    #[cfg(target_os = "linux")]
    {
        let metadata = file.metadata().with_context(|| path.display().to_string())?;
        if metadata.mode() & 0o077 != 0 || owner.is_some_and(|uid| uid != file_owner) {
            bail!("{}: 类型、属主或权限不符合要求", path.display());
        }
    }
    #[cfg(windows)]
    let _ = (file_owner, owner);
    let mut file = file;
    let metadata = file.metadata().with_context(|| path.display().to_string())?;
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
    let (file, file_owner) = bee_local_config::open_readonly(path).with_context(|| path.display().to_string())?;
    #[cfg(target_os = "linux")]
    {
        let metadata = file.metadata().with_context(|| path.display().to_string())?;
        if !metadata.is_file() || metadata.mode() & 0o077 != 0 || owner.is_some_and(|uid| uid != file_owner) {
            bail!("{}: 类型、属主或权限不符合要求", path.display());
        }
    }
    #[cfg(windows)]
    {
        let _ = (file_owner, owner);
        if !file.metadata().with_context(|| path.display().to_string())?.is_file() {
            bail!("{}: 不是普通文件", path.display());
        }
    }
    Ok(())
}
fn load_config(path: &Path) -> Result<(Value, Owner)> {
    let (bytes, owner) = read_file(path, None, 64 * 1024)?;
    let text = std::str::from_utf8(&bytes).context("配置不是 UTF-8")?;
    let value: Value = toml_edit::de::from_str(text).context("配置不是有效 TOML")?;
    if !value.is_object() {
        bail!("配置顶层不是表");
    }
    #[cfg(target_os = "linux")]
    let value = {
        let defaults = bee_local_config::network_registry::MemberPaths::for_config(path)?;
        let mut value = value;
        let table = value.as_object_mut().context("配置顶层不是表")?;
        for (key, path) in [
            ("identity_file", defaults.identity_file),
            ("ticket_file", defaults.ticket_file),
            ("state_dir", defaults.state_dir),
            ("control_socket", defaults.control_socket),
        ] {
            if !table.contains_key(key) {
                table.insert(key.to_owned(), serde_json::to_value(path)?);
            }
        }
        value
    };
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
        if !metadata.is_dir() || u64::from(metadata.uid()) != owner || metadata.mode() & 0o077 != 0 {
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
    read_file(path_field(config, "ticket_file")?, Some(owner), TICKET_LEN as u64)?;
    let state = path_field(config, "state_dir")?;
    check_state_dir(state, owner)?;
    let management = config
        .get("management")
        .filter(|v| v.is_object())
        .context("缺少或无效的 management")?;
    if management.get("state_file").is_some() {
        check_file(path_field(management, "state_file")?, Some(owner))?;
    } else {
        check_file(&state.join("management.state"), Some(owner))?;
    }
    Ok("身份、票据、状态目录和治理状态文件存在且权限符合要求".into())
}
fn ticket_check(config: &Value, owner: Owner, now: u64, status: Option<&bee::NodeStatus>) -> Result<String> {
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
                    port.parse::<u16>().ok().filter(|p| *p != 0).context("bind 端口无效")?,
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

#[derive(Clone, Copy)]
struct PortStatus<'a> {
    bind: Option<&'a [SocketAddr]>,
    transport: Option<&'a bee::TransportStatusResponse>,
}

impl<'a> From<&'a bee::NodeStatusResponse> for PortStatus<'a> {
    fn from(status: &'a bee::NodeStatusResponse) -> Self {
        Self {
            bind: status.bind.as_deref(),
            transport: status.transport.as_ref(),
        }
    }
}

fn compare_ports(config: &Value, status: PortStatus<'_>) -> Result<(String, bool, bool)> {
    let declared = expected_binds(config)?;
    let waits = status
        .transport
        .map(|transport| transport.waiting.as_slice())
        .unwrap_or_default();
    let waiting_all = waits.iter().any(|wait| wait.declaration.is_none());
    let waiting: BTreeSet<usize> = waits.iter().filter_map(|wait| wait.declaration).collect();
    let active: Vec<&ExpectedBind> = declared
        .iter()
        .filter(|(index, _)| match index {
            None => !waiting_all,
            Some(index) => !waiting.contains(index),
        })
        .map(|(_, bind)| bind)
        .collect();
    let actual = status
        .bind
        .context("运行状态缺少 bind")?
        .iter()
        .copied()
        .filter(|address| address.port() != 0)
        .collect::<BTreeSet<_>>();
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
        .map(|wait| {
            let declaration = wait
                .declaration
                .map_or_else(|| "auto".to_owned(), |index| index.to_string());
            format!("{declaration}:{}", wait.reason)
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
/// 所有诊断项读取同一次类型化 RPC 的结果。
struct Status {
    response: bee::NodeStatusResponse,
}

fn node_status(socket: &Path, target: Option<&target::Target>) -> Result<Status> {
    let service = target.map(|t| {
        (
            if t.protocol == bee_core::management::PacketProto::Tcp {
                6
            } else {
                17
            },
            t.port.get(),
        )
    });
    let response = bee::Client::new(socket)
        .status_for(target.map(|t| t.ip), service)
        .with_context(|| format!("无法读取 {} 的运行状态", socket.display()))?;
    Ok(Status { response })
}

fn local_status(socket: &Path) -> Result<bee::member_status::MemberStatus> {
    bee::Client::new(socket)
        .local_control()
        .status()
        .map_err(anyhow::Error::from)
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
                "DCO_FAMILY_NOT_FOUND" => "未找到 bee_dco 的 Generic Netlink family，请在客体内检查模块加载和签名信任",
                "DCO_FEATURES_UNSUPPORTED" => "内核不支持所需的角色或地址族，请核对客体内加载的模块版本",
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
    if let Some(result) = kernel_dataplane(&status.response.platform) {
        return result;
    }
    match status.response.mode.as_deref() {
        Some("userspace") => (Level::Ok, "Windows 成员按配置使用用户态数据面，不创建或接管 TUN".into()),
        Some("host") => match status.response.tun.as_ref() {
            Some(tun) => match tun.applied {
                Some(applied) => (
                    Level::Ok,
                    format!(
                        "Windows host 模式使用 Wintun {}，已应用配置版本 {}（设备代次 {}）",
                        tun.name, applied.version, applied.generation
                    ),
                ),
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
        Some(mode) => (Level::Warning, format!("未知的数据面模式 {mode}")),
        None => (Level::Warning, "无法确定运行中的数据面模式".into()),
    }
}

fn diagnostic_target(options: &Options) -> Option<target::Target> {
    use bee_core::management::PacketProto;
    options.target.map(|ip| {
        let (protocol, port) = match (options.tcp, options.udp) {
            (Some(port), None) => (PacketProto::Tcp, port),
            (None, Some(port)) => (PacketProto::Udp, port),
            _ => unreachable!("Clap 要求目标恰好指定一个端口"),
        };
        target::Target { ip, protocol, port }
    })
}

/// 配置不可用时只使用授权的控制入口，不推断配置或读取材料。
fn member_paths(report: &mut Report, view: &bee::member_status::MemberStatus) {
    for peer in &view.diagnostics.reachable {
        report.add(
            "member_path",
            if peer.active_paths == 0 {
                Level::Warning
            } else {
                Level::Ok
            },
            format!(
                "本机成员 {}，{}",
                hex_bytes(&peer.peer),
                crate::inspect::member_diagnostic(peer)
            ),
        );
    }
    for path in &view.scheduler.paths {
        if let Some(record) = view
            .path_metrics
            .iter()
            .find(|r| r.path == path.path && r.metrics.generation == path.generation)
        {
            let metrics = &record.metrics;
            let sent = metrics.udp_sent_frames.saturating_add(metrics.tcp_sent_frames);
            report.add(
                "path_traffic",
                Level::Ok,
                format!(
                    "路径 {} 经 {} 至 {}，累计 DATA 发送={} 接收={}，应用探测发送={} 收到={}；不代表当前流量",
                    hex_bytes(&path.path),
                    hex_bytes(&path.next_hop),
                    hex_bytes(&path.peer),
                    sent,
                    metrics.rx_verified_frames,
                    metrics.probe_sent,
                    metrics.probe_received
                ),
            );
        }
    }
}

fn inspect_target(
    target: &target::Target,
    report: &mut Report,
    config: Option<&Value>,
    mut status: Result<Status>,
    socket: Option<&Path>,
) {
    use std::net::IpAddr;
    let protocol = match target.protocol {
        bee_core::management::PacketProto::Tcp => 6,
        bee_core::management::PacketProto::Udp => 17,
        _ => unreachable!(),
    };
    let facts = status
        .as_mut()
        .ok()
        .and_then(|s| s.response.target.take())
        .unwrap_or_default();
    let kind = facts.ownership.as_deref().unwrap_or("unknown");
    let peer = facts.peer.as_deref().unwrap_or("未知");
    let relation = status
        .as_mut()
        .ok()
        .and_then(|s| s.response.peering.take())
        .and_then(|p| {
            p.relations
                .into_iter()
                .find(|r| Some(&r.relation) == facts.relation.as_ref())
        });
    let mut local = false;
    let mut source = None;
    let mut network = None;
    if let Ok(status) = &mut status {
        let node = &status.response.node;
        source = match target.ip {
            IpAddr::V4(_) => node.ipv4.map(IpAddr::V4),
            IpAddr::V6(_) => node.ipv6.map(IpAddr::V6),
        };
        local = source == Some(target.ip);
        network = Some(hex_bytes(&node.network_id));
        status.response.peering = None;
    }
    // 复用配置候选规则和本机地址检查，不让通用检查枚举所有路径、历史丢包。
    let mut checks = Report::new();
    target.inspect(&mut checks, config, status, None);
    let (intro, rest): (Vec<_>, _) = checks
        .checks
        .into_iter()
        .partition(|check| matches!(check.name, "target" | "node_status" | "address"));
    for check in intro {
        report.add(check.name, check.status, check.detail);
    }
    local |= kind == "local";
    match kind {
        "member" | "unrouted_member" => report.add("ownership", Level::Ok, format!("本网络成员 {peer}")),
        "relation" => report.add("ownership", Level::Ok, format!("本侧目录中的跨网成员 {peer}")),
        "route" => report.add("ownership", Level::Warning, format!("路由下一跳 {peer}，最终归属未知")),
        "conflict" => report.add("ownership", Level::Error, "地址归属冲突，节点拒绝转发"),
        "reserved" => report.add("ownership", Level::Error, "保留目的地址，节点拒绝转发"),
        _ if local => report.add("ownership", Level::Ok, "本机业务地址"),
        _ => report.add("ownership", Level::Warning, "本侧无法确认目标归属"),
    }
    let view = socket.and_then(|socket| match local_status(socket) {
        Ok(view) => Some(view),
        Err(error) => {
            report.add("runtime", Level::Error, format!("无法读取成员状态：{error:#}"));
            None
        }
    });
    let flows: Vec<_> = view
        .iter()
        .flat_map(|v| &v.scheduler.flows)
        .filter(|flow| {
            flow.destination == target.ip && flow.destination_port == target.port.get() && flow.protocol == protocol
        })
        .collect();
    if flows.is_empty() {
        match source {
            Some(ip) => report.add(
                "source",
                Level::Ok,
                format!("本机候选业务地址 {ip}，实际源地址和端口未知"),
            ),
            None => report.add("source", Level::Warning, "未见同地址族业务地址，实际源地址未知"),
        }
    } else {
        for flow in &flows {
            report.add(
                "source",
                Level::Ok,
                format!("匹配流的源地址 {}，源端口 {}", flow.source, flow.source_port),
            );
        }
    }
    let network = network.as_deref().unwrap_or("未知");
    if let Some(r) = &relation {
        report.add(
            "network",
            if r.active { Level::Ok } else { Level::Warning },
            format!(
                "本机网络 {network}，关系 {}，对端网络 {}，活跃={}",
                r.relation, r.remote_network, r.active
            ),
        );
        report.add(
            "access",
            if r.access.approved { Level::Ok } else { Level::Warning },
            format!("本侧关系访问用途 {}，不能推定该端口已放行", r.access.state),
        );
    } else if local || matches!(kind, "member" | "route" | "unrouted_member") {
        report.add("network", Level::Ok, format!("本机网络 {network}，未使用跨网地址映射"));
    } else {
        report.add(
            "network",
            Level::Warning,
            format!(
                "本机网络 {network}，匹配关系 {}",
                facts.relation.as_deref().unwrap_or("未知")
            ),
        );
    }
    if facts.source_owned == Some(false) {
        report.add("source_policy", Level::Error, "候选源地址不属于本机跨网成员");
    }
    if facts.lease_valid == Some(false) {
        report.add("lease", Level::Warning, "本侧成员租约检查未通过");
    }
    if !local {
        let source = facts.source.as_deref().unwrap_or("未知");
        let mut policy = |name, label, decision| {
            let (level, outcome) = match decision {
                Some(false) => (Level::Error, "拒绝"),
                Some(true) => (Level::Ok, "该项未拒绝"),
                None => (Level::Warning, "未知，缺少运行事实或结果取决于源端口"),
            };
            report.add(
                name,
                level,
                format!("{label}（候选源 {source}，新流，非零源端口）：{outcome}"),
            );
        };
        if kind == "relation" {
            policy("initiate_access", "本侧跨网发起访问", facts.initiate_access);
        } else if matches!(kind, "member" | "route" | "unrouted_member") {
            policy("node_acl", "本侧节点 ACL", facts.node_acl);
        }
        policy("local_acl", "运行中的本机包 ACL", facts.packet_acl);
        policy("managed_acl", "本侧治理包 ACL", facts.managed_acl);
        if facts.packet_acl.is_none() {
            for check in rest
                .into_iter()
                .filter(|check| matches!(check.name, "packet_acl" | "config_checks"))
            {
                report.add(check.name, check.status, check.detail);
            }
        }
    }
    if local {
        report.add("credential", Level::Ok, "本机业务地址无需跨网凭据");
        report.add("route", Level::Ok, "本机目标无需成员路径");
        report.add("queue", Level::Ok, "本机目标无需等待成员路径");
        report.add(
            "next",
            Level::Ok,
            format!("核对本机监听地址、端口 {} 和宿主防火墙", target.port),
        );
        return;
    }
    if let Some(r) = &relation {
        report.add(
            "member_credential",
            if r.local_member_credential {
                Level::Ok
            } else {
                Level::Warning
            },
            format!("本侧关系成员凭据可用={}", r.local_member_credential),
        );
    }
    match facts.credential {
        Some(true) => report.add(
            "credential",
            Level::Ok,
            "候选源地址到目标服务至少一个源端口有有效访问凭据；实际源端口仍需核对",
        ),
        Some(false) => report.add("credential", Level::Warning, "未见满足新流有效期要求的目标服务访问凭据"),
        None if matches!(kind, "member" | "route" | "unrouted_member") => {
            report.add("credential", Level::Ok, "普通成员路径无需跨网访问凭据")
        }
        None => report.add("credential", Level::Warning, "目标访问凭据未知"),
    }
    if let Some(count) = facts.relation_paths {
        report.add(
            "route",
            if count > 0 { Level::Ok } else { Level::Warning },
            format!("该关系到目标成员的就绪候选路径 {count} 条，实际选路未知"),
        );
    }
    if let Some(ready) = facts.mesh_ready {
        report.add(
            "route",
            if ready || facts.privacy_ready == Some(true) {
                Level::Ok
            } else {
                Level::Warning
            },
            format!(
                "成员路径就绪={ready}，隐私中继就绪={}",
                facts.privacy_ready.unwrap_or(false)
            ),
        );
    } else if kind == "unrouted_member" {
        report.add("route", Level::Warning, "本侧有地址归属，但没有成员下一跳");
    }
    if flows.is_empty() {
        report.add("flow_view", Level::Warning, "未见匹配的流绑定，实际路径未知");
    }
    if let Some(view) = &view {
        let scheduler = &view.scheduler;
        if matches!(kind, "route" | "unknown" | "unrouted_member")
            && let Some(bee::member_status::TopologyStatus::Enabled(topology)) = &view.topology
            && let Some(routing) = &topology.routing
        {
            target_routes(report, routing, target.ip);
        }
        for flow in &flows {
            let id = hex_bytes(&flow.path);
            if let Some(path) = scheduler.paths.iter().find(|path| path.path == flow.path) {
                report.add(
                    "flow",
                    Level::Ok,
                    format!(
                        "源 {} 端口 {}，绑定路径 {id}，经 {} 至 {}；不证明业务送达",
                        flow.source,
                        flow.source_port,
                        hex_bytes(&path.next_hop),
                        hex_bytes(&path.peer)
                    ),
                );
                if scheduler.blocked_peers.iter().any(|peer| peer.0 == path.peer) {
                    report.add("policy", Level::Warning, "该绑定路径的对端位于本侧调度阻止列表");
                }
            } else {
                report.add(
                    "flow",
                    Level::Warning,
                    format!("绑定路径 {id} 未见安装记录，下一跳未知"),
                );
            }
        }
        if scheduler.paths_total > scheduler.paths.len() || scheduler.flows_total > scheduler.flows.len() {
            report.add("flow_view", Level::Warning, "路径或流列表已截断");
        }
    }
    match (
        facts.discovery_queue,
        facts.relation_queue,
        facts.path_wait,
        facts.aggregate_queue,
    ) {
        (Some(d), Some(r), Some(p), Some(a)) => report.add(
            "queue",
            Level::Ok,
            format!(
                "该目标服务当前排队 {} 包（发现 {d}、关系 {r}、路径 {p}、聚合 {a}）",
                d + r + p + a
            ),
        ),
        _ => report.add("queue", Level::Warning, "目标队列未知"),
    }
    report.add(
        "unknown",
        Level::Warning,
        "远端转发、规则、监听和回包未知；分次读取的状态可能变化",
    );
    let next = match kind {
        "conflict" | "unknown" => "核对成员地址与跨网目录",
        "reserved" => "核对目的地址",
        _ if facts.credential == Some(false) => "核对本侧访问用途、授权范围和凭据有效期",
        _ if facts.mesh_ready == Some(false) || facts.relation_paths == Some(0) => "核对该成员会话与可用路径",
        _ => "对照双端规则、监听及应用收发",
    };
    report.add("next", Level::Ok, next);
}

fn target_routes(report: &mut Report, routing: &bee::RoutingObservation, ip: std::net::IpAddr) {
    use bee_core::{
        network_config::Cidr,
        prefix::Prefix,
        routing::{is_lan, reserved_destination},
    };
    let matching = |text: &str| {
        let cidr = text.parse::<Cidr>().ok()?;
        Prefix::new(cidr.address(), cidr.prefix_len())?
            .contains(ip)
            .then_some(cidr)
    };
    if reserved_destination(ip) {
        report.add("route", Level::Warning, "Bee 路由拒绝该保留目的地址");
    } else if let Some(prefix) = routing.blocked_prefixes.iter().find(|p| matching(p).is_some()) {
        report.add("route", Level::Warning, format!("本侧接收策略阻止前缀 {prefix}"));
    } else if let Some(conflict) = routing.conflicts.iter().find(|c| matching(&c.prefix).is_some()) {
        report.add(
            "route",
            Level::Warning,
            format!("公告前缀 {} 存在冲突", conflict.prefix),
        );
    } else if let Some((prefix, route)) = routing
        .routes
        .iter()
        .filter(|r| r.status == bee::RoutingRouteStatus::Active)
        .filter_map(|r| Some((matching(&r.advertisement.prefix)?, r)))
        .max_by_key(|(p, _)| p.prefix_len())
    {
        if prefix.prefix_len() == 0 && is_lan(ip) {
            let action = if routing.exit_allow_lan {
                "绕过出口"
            } else {
                "拒绝"
            };
            report.add(
                "route",
                Level::Warning,
                format!("仅匹配默认公告，局域网目标按出口策略{action}"),
            );
        } else {
            report.add(
                "route",
                Level::Ok,
                format!(
                    "最长匹配的活动公告 {prefix}，公告节点 {}；不证明实际选路",
                    hex_bytes(&route.advertisement.advertiser)
                ),
            );
        }
    }
    if routing.materialized != routing.version {
        report.add("route", Level::Warning, "路由版本尚未物化，无法确认公告已生效");
    }
}

fn network_matches(report: &mut Report, status: &Result<Status>, expected: Option<&str>) -> bool {
    let Some(expected) = expected else { return true };
    match status {
        Ok(s) if expected.eq_ignore_ascii_case(&hex_bytes(&s.response.node.network_id)) => return true,
        Ok(_) => report.add("network", Level::Error, "运行节点与注册网络不一致，停止诊断"),
        Err(e) => report.add("network", Level::Error, format!("无法核对注册网络：{e:#}")),
    }
    false
}

fn runtime_only(options: &Options, report: &mut Report, socket: &Path, expected: Option<&str>) {
    let target = diagnostic_target(options);
    let status = node_status(socket, target.as_ref());
    if !network_matches(report, &status, expected) {
        return;
    }
    if let Some(target) = &target {
        inspect_target(target, report, None, status, Some(socket));
        return;
    }
    if selected(options, Section::Ports) {
        match &status {
            Ok(status) => report.add(
                "ports",
                Level::Warning,
                format!("运行监听 {:?}；配置不可读，无法比较", status.response.bind),
            ),
            Err(error) => report.add("ports", Level::Error, format!("{error:#}")),
        }
    }
    if selected(options, Section::Governance) {
        match &status {
            Ok(status) => report.add(
                "governance",
                Level::Warning,
                format!(
                    "运行治理视图 {:?}；未检查受保护材料或治理链",
                    status.response.management
                ),
            ),
            Err(error) => report.add("governance", Level::Error, format!("{error:#}")),
        }
    }
    if selected(options, Section::Dataplane) {
        let (level, detail) = match &status {
            Ok(status) => dataplane(status),
            Err(error) => (Level::Error, format!("{error:#}")),
        };
        report.add("dataplane", level, detail);
    }
    if selected(options, Section::Connectivity) {
        match local_status(socket) {
            Ok(view) => {
                member_paths(report, &view);
                let peers = &view.diagnostics.reachable;
                let reachable = peers.iter().filter(|peer| peer.active_paths > 0).count();
                let unavailable = peers
                    .iter()
                    .filter(|peer| peer.active_paths == 0)
                    .map(|peer| hex_bytes(&peer.peer))
                    .collect::<Vec<_>>();
                report.add(
                    "peers",
                    if unavailable.is_empty() {
                        Level::Ok
                    } else {
                        Level::Warning
                    },
                    format!(
                        "本机已有活动路径 {reachable}/{}；无活动路径 {unavailable:?}",
                        peers.len()
                    ),
                );
            }
            Err(error) => report.add("peers", Level::Error, format!("无法读取 peer 路径: {error:#}")),
        }
    }
    if selected(options, Section::Firewall) {
        report.add("firewall", Level::Warning, "未检查宿主防火墙或外层网络规则");
    }
}

fn inspect(options: &Options) -> Report {
    let mut report = Report::new();
    if options.target.is_none() && selected(options, Section::Version) {
        report.add("version", Level::Ok, super::version::SUMMARY);
    }
    if options.only == Some(Section::Version) {
        return report;
    }
    if options.config.is_none()
        && let Some(socket) = options.socket.as_deref()
    {
        if options.only == Some(Section::Config) {
            report.add("config", Level::Error, "仅指定控制入口时无法检查配置，请指定 --config");
            return report;
        }
        report.add("config", Level::Warning, "未指定配置；仅检查该控制入口的运行状态");
        runtime_only(options, &mut report, socket, None);
        return report;
    }
    use bee::network_registry::DiagnosticTarget;
    let (path, socket, expected) = match &options.config {
        Some(path) => (path.clone(), options.socket.clone(), None),
        None => match bee::network_registry::diagnostic_target(options.instance.as_ref()) {
            Ok(DiagnosticTarget::Member(network)) => (
                network.member_config,
                Some(network.member_socket),
                Some(network.network),
            ),
            Ok(DiagnosticTarget::Runtime {
                socket,
                network,
                reason,
            }) => {
                if options.only == Some(Section::Config) {
                    report.add("config", Level::Error, reason.to_string());
                } else {
                    report.add("config", Level::Warning, format!("{reason}；仅检查运行状态"));
                    runtime_only(options, &mut report, &socket, Some(&network));
                }
                return report;
            }
            Err(error) => {
                report.add(
                    "config",
                    Level::Error,
                    format!("{error}。也可用 --config 指定成员配置文件。"),
                );
                return report;
            }
        },
    };
    let (config, owner) = match load_config(&path) {
        Ok(config) => config,
        Err(error) => {
            let denied = error.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied)
            });
            if denied
                && options.only != Some(Section::Config)
                && let Some(socket) = socket.as_deref()
            {
                report.add("config", Level::Warning, format!("{error:#}；仅检查运行状态"));
                runtime_only(options, &mut report, socket, expected.as_deref());
            } else {
                report.add("config", Level::Error, format!("{error:#}"));
            }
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
    let socket = socket
        .as_deref()
        .or_else(|| config.get("control_socket").and_then(Value::as_str).map(Path::new));
    let target = diagnostic_target(options);
    let status = socket
        .context("缺少 control_socket；可用 --socket 指定")
        .and_then(|socket| node_status(socket, target.as_ref()));
    // 成员离线时仍检查本地材料，但不能通过另一次查询采信未经核对的运行状态。
    let socket = if expected.is_some() && status.is_err() {
        None
    } else if network_matches(&mut report, &status, expected.as_deref()) {
        socket
    } else {
        return report;
    };
    if let Some(target) = &target {
        inspect_target(target, &mut report, Some(&config), status, socket);
        return report;
    }
    if selected(options, Section::Ports) {
        match status
            .as_ref()
            .map_err(|error| anyhow!("{error:#}"))
            .and_then(|status| compare_ports(&config, PortStatus::from(&status.response)))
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
            Ok(now) => ticket_check(&config, owner, *now, status.as_ref().ok().map(|s| &s.response.node)),
            Err(error) => Err(anyhow!("{error:#}")),
        };
        report.result("ticket", ticket);
        match &status {
            Ok(Status { response }) if response.management.is_none() => {
                let (level, detail) = if response.node.management_ready {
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
            Ok(Status { response })
                if response
                    .management
                    .as_ref()
                    .is_some_and(|management| management.enabled)
                    && response.node.management_ready
                    && response.head.as_ref().and_then(|head| head.as_ref()).is_some() =>
            {
                let head = response
                    .head
                    .as_ref()
                    .and_then(|head| head.as_ref())
                    .expect("head presence checked");
                report.add(
                    "governance",
                    Level::Ok,
                    format!("本机运行视图 head {}；未核对远端或重新读取治理链", head.seq),
                );
            }
            Ok(Status { response }) => report.add(
                "governance",
                Level::Error,
                format!("治理运行视图不可用: {:?}", response.management),
            ),
            Err(error) => report.add(
                "governance",
                Level::Error,
                format!("无法读取运行中的治理视图: {error:#}"),
            ),
        }
        if let Ok(Status { response }) = &status
            && let Some(peering) = &response.peering
        {
            for relation in &peering.relations {
                let level = if relation.active && relation.missing.is_empty() {
                    Level::Ok
                } else {
                    Level::Warning
                };
                report.add(
                    "peering",
                    level,
                    format!(
                        "跨网关系 {} 活跃={} 缺失={}",
                        relation.relation,
                        relation.active,
                        if relation.missing.is_empty() {
                            "无".to_owned()
                        } else {
                            relation.missing.join(",")
                        }
                    ),
                );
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
    if selected(options, Section::Connectivity) {
        match &status {
            Ok(Status { response }) => {
                let summary = response.connectivity_summary.as_ref();
                let dht = summary.map(|summary| &summary.dht);
                match dht {
                    Some(bee::DhtStatus::Available(dht)) if dht.enabled => {
                        let describe = |family: &Option<bee::DhtFamilyStatus>| {
                            family.as_ref().map_or_else(
                                || "未报告".to_owned(),
                                |f| {
                                    format!(
                                        "{} 查询错误={} 公告错误={}",
                                        f.state,
                                        f.error.as_deref().unwrap_or("-"),
                                        f.announce_error.as_deref().unwrap_or("-")
                                    )
                                },
                            )
                        };
                        report.add(
                            "dht",
                            Level::Warning,
                            format!(
                                "{}，IPv4={}，IPv6={}，最近错误 {}；运行状态不报告 bootstrap 是否成功",
                                if dht.partial { "部分可用" } else { "已启用" },
                                describe(&dht.ipv4),
                                describe(&dht.ipv6),
                                dht.last_error.as_deref().unwrap_or("null")
                            ),
                        );
                    }
                    Some(_) => report.add("dht", Level::Warning, "未启用或状态不可用；无法验证 DHT bootstrap"),
                    None => report.add("dht", Level::Warning, "运行状态未报告 DHT 状态；无法验证 DHT bootstrap"),
                }
                let empty_bootstraps = config
                    .get("bootstraps")
                    .and_then(Value::as_array)
                    .is_some_and(Vec::is_empty);
                let dht_enabled = matches!(dht, Some(bee::DhtStatus::Available(dht)) if dht.enabled);
                if empty_bootstraps && !dht_enabled {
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
                match socket.map(local_status).transpose() {
                    Ok(Some(view)) => {
                        member_paths(&mut report, &view);
                        let peers = &view.diagnostics.reachable;
                        let reachable = peers.iter().filter(|peer| peer.active_paths > 0).count();
                        let unavailable = peers
                            .iter()
                            .filter(|peer| peer.active_paths == 0)
                            .map(|peer| hex_bytes(&peer.peer))
                            .collect::<Vec<_>>();
                        let level = if unavailable.is_empty() {
                            Level::Ok
                        } else {
                            Level::Warning
                        };
                        report.add(
                            "peers",
                            level,
                            format!(
                                "本机已有活动路径 {reachable}/{}；无活动路径 {unavailable:?}；状态未知 0",
                                peers.len()
                            ),
                        );
                    }
                    Ok(None) => report.add("peers", Level::Warning, "缺少控制入口"),
                    Err(error) => report.add("peers", Level::Warning, format!("无法读取 peer 路径: {error}")),
                }
            }
            Err(error) => report.add("connectivity", Level::Error, format!("{error:#}")),
        }
    }
    if selected(options, Section::Firewall) {
        let external = match &status {
            Ok(Status { response }) => response
                .connectivity_summary
                .as_ref()
                .map(|summary| {
                    summary
                        .stun
                        .iter()
                        .map(|entry| entry.external.to_string())
                        .collect::<BTreeSet<_>>()
                })
                .unwrap_or_default(),
            Err(_) => BTreeSet::new(),
        };
        let binds = match &status {
            Ok(Status { response }) => response
                .bind
                .as_ref()
                .map(|bind| bind.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "))
                .unwrap_or_else(|| "未知".into()),
            Err(_) => "未知".into(),
        };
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
    type PortWait = (Option<usize>, &'static str);
    fn check(
        config: &Value,
        bind: &[&'static str],
        state: Option<(&'static str, &[PortWait])>,
    ) -> Result<(String, bool, bool)> {
        let bind = bind
            .iter()
            .map(|address| address.parse::<SocketAddr>().unwrap())
            .collect::<Vec<_>>();
        let transport = state.map(|(state, waits)| bee::TransportStatusResponse {
            state: state.to_owned(),
            waiting: waits
                .iter()
                .map(|(declaration, reason)| bee::TransportWaitResponse {
                    declaration: *declaration,
                    reason: (*reason).to_owned(),
                })
                .collect(),
        });
        compare_ports(
            config,
            PortStatus {
                bind: Some(&bind),
                transport: transport.as_ref(),
            },
        )
    }
    #[test]
    fn ports_match_and_mismatch() {
        let config = json!({"bind":["192.0.2.1:47822"]});
        let waiting = check(
            &config,
            &[],
            Some(("offline", &[(Some(0), "BIND_ADDRESS_UNAVAILABLE")])),
        )
        .unwrap();
        assert!(waiting.0.contains("等待 0:BIND_ADDRESS_UNAVAILABLE"));
        assert!(
            check(
                &json!({"bind":["192.0.2.1:47822", "192.0.2.2:47822"]}),
                &["192.0.2.2:47822"],
                Some(("partial", &[(Some(0), "BIND_ADDRESS_UNAVAILABLE")])),
            )
            .is_ok()
        );
        assert!(check(&json!({}), &[], Some(("offline", &[(None, "BIND_AUTO_EMPTY")])),).is_ok());
        assert!(check(&config, &["192.0.2.1:47822"], None).is_ok());
        assert!(check(&config, &["192.0.2.1:47823"], None).is_err());
        assert!(check(&config, &["192.0.2.2:47822"], None).is_err());
        assert!(check(&config, &["192.0.2.1:47822", "192.0.2.2:47822"], None,).is_err());
        let ephemeral = json!({"bind":["127.0.0.1:0"]});
        assert!(check(&ephemeral, &["127.0.0.1:47822"], None).unwrap().2);
        assert!(check(&ephemeral, &["127.0.0.2:47822"], None).is_err());
        assert!(check(&ephemeral, &["127.0.0.1:0"], None).is_err());
        assert!(check(&ephemeral, &["127.0.0.1:47822", "127.0.0.1:47823"], None,).is_err());
        let interface = json!({"bind":["eth0"],"listen_port":47822});
        assert!(check(&interface, &["192.0.2.1:47822"], None).unwrap().1);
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
