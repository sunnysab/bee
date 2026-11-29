//! `bench` 的参数解析、本地命令提交与结果呈现。
//!
//! 只通过本地 Unix 控制入口提交 `bench_start`/`bench_status`：不在 CLI 侧建路径、发探针、
//! 做名字解析或推算指标。owner 的 `command_error` 转成本命令自己的稳定错误码，退出码由
//! `Failure::exit_code` 给出；一次提交后不重放。
//!
//! 没取得 p50、p95 或接收吞吐的通道按不完整交付：输出不写 0 或推算值，命令以非零退出码
//! 结束。两项速率必须分开读：`offered_mbps` 是固定前向测试投送到发送路径的负载速率，
//! `receive` 是对端实际收到的唯一负载；两者都只计 Chunk 负载，都按首块到末块计时，
//! 达到有限负载不等于峰值，更不是链路容量。`sent` 是本端实际发出的字节与块数，
//! `lost_chunks` 是两者之差，同时包含真丢包与收端窗口关闭后才到、因此未计入的块。
//! `completed` 给出这一轮停下来的原因。`reply` 是本端在回程上观察到的入站末跳，
//! 不是对端的首跳。
use mesh_core::Error;
use serde_json::{Value, json};
use std::{
    fmt,
    io::Write,
    net::IpAddr,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

/// 与 `show`/`stats` 相同的默认本地控制入口。
const DEFAULT_SOCKET: &str = "/run/bee/member.sock";
/// 轮询间隔远短于 daemon 的单项时限；总等待覆盖 daemon 的 30 秒上限。
const POLL_INTERVAL: Duration = Duration::from_millis(250);
const WAIT_LIMIT: Duration = Duration::from_secs(35);
/// 输出格式的固定版本；字段增删必须换版本。
const SCHEMA: &str = "bee.bench.v1";
/// 与 `path_metrics_transport_order` 一致的顺序，也是唯一接受的通道名。
const TRANSPORTS: [&str; 4] = ["udp4", "udp6", "tcp4", "tcp6"];

/// 本命令的失败：本地参数或连接失败，或 owner 明确拒绝并给出了原因。
pub struct Failure {
    code: &'static str,
    /// owner 在 `command_error` 里给出的稳定原因；本地失败时没有。
    reason: Option<String>,
}

impl Failure {
    fn new(code: &'static str) -> Self {
        Self { code, reason: None }
    }

    /// 调用方据此决定退出码：2 参数，3 拒绝，4 结果未知，5 结果不完整，其余本地失败。
    pub fn exit_code(&self) -> u8 {
        match self.code {
            "BENCH_BAD_ARGUMENTS" | "BENCH_BAD_TARGET" | "BENCH_BAD_CHANNEL" => 2,
            "BENCH_CONTROL_REJECTED" => 3,
            "CONTROL_RESULT_UNKNOWN" => 4,
            "BENCH_INCOMPLETE" => 5,
            _ => 1,
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.reason {
            Some(reason) => write!(f, "{}: {reason}", self.code),
            None => f.write_str(self.code),
        }
    }
}

/// `bench` 是第一个参数，或出现在前置的 `--socket <path>` / `--json` 之后。
///
/// `show`/`stats` 也用同样的 `--socket` 前置形式；它们的参数里没有 `bench`，仍由原来的分派
/// 处理。遇到其它参数一律不抢，交给原来的分派报参数错误。
pub fn requested(args: &[String]) -> bool {
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            // 带值选项的参数也要跳过，免得把叫 bench 的路径当成命令。
            "--socket" | "--channel" => index += 2,
            "--json" => index += 1,
            "bench" => return true,
            _ => return false,
        }
    }
    false
}

pub fn run(args: &[String]) -> Result<(), Failure> {
    let args = arguments(args)?;
    let started = start(&args)?;
    let mut report = wait(&args, &started)?;
    // 指定了单一通道时只呈现出那种传输的结果；其它传输不属于本次请求。
    if let Some(channel) = &args.channel {
        report
            .channels
            .retain(|entry| entry.transport == channel.as_str());
    }
    let mut out = std::io::stdout().lock();
    let written = if args.json {
        write_json(&args, &report, &mut out)
    } else {
        write_text(&args, &report, &mut out)
    };
    written.map_err(|_| Failure::new("BENCH_OUTPUT_FAILED"))?;
    // 完整结果已经交付；失败通道或缺失样本只影响退出码，不改成另一份报告。
    match shortfall(&report, args.channel.as_deref()) {
        Some(reason) => Err(Failure {
            code: "BENCH_INCOMPLETE",
            reason: Some(reason),
        }),
        None => Ok(()),
    }
}

/// 不完整的摘要：逐个写出失败或缺指标的通道，便于直接定位。
fn shortfall(report: &Report, channel: Option<&str>) -> Option<String> {
    if report.channels.is_empty() {
        return Some(match channel {
            Some(channel) => format!("no {channel} channel was measured"),
            None => "no channel was measured".to_string(),
        });
    }
    let reasons: Vec<String> = report
        .channels
        .iter()
        .filter(|entry| !measured(entry))
        .map(describe)
        .collect();
    (!reasons.is_empty()).then(|| reasons.join("; "))
}

/// 一条不完整通道的简短原因：失败就带 `error`，否则列出缺的指标。
fn describe(channel: &Channel) -> String {
    let mut missing = Vec::new();
    if channel.rtt.as_ref().and_then(|rtt| rtt.p50).is_none() {
        missing.push("p50");
    }
    if channel.rtt.as_ref().and_then(|rtt| rtt.p95).is_none() {
        missing.push("p95");
    }
    if channel.receive.is_none() {
        missing.push("receive");
    }
    let mut text = format!("{}/{} {}", channel.path, channel.transport, channel.status);
    if let Some(error) = &channel.error {
        text.push_str(&format!(" ({error})"));
    }
    if !missing.is_empty() {
        text.push_str(&format!(" without {}", missing.join("+")));
    }
    text
}

struct Args {
    socket: PathBuf,
    /// 已规范化的全 Node ID 或字面量 IP，交给 owner。
    target: String,
    /// 只测这一种传输；缺省由 owner 依次测当前可用通道。
    channel: Option<String>,
    json: bool,
}

fn arguments(args: &[String]) -> Result<Args, Failure> {
    let mut socket = None;
    let mut channel = None;
    let mut json = false;
    let mut positionals = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        index += 1;
        match arg {
            "--json" if !json => json = true,
            "--socket" if socket.is_none() => match args.get(index) {
                Some(path) if !path.is_empty() => {
                    socket = Some(PathBuf::from(path));
                    index += 1;
                }
                _ => return Err(Failure::new("BENCH_BAD_ARGUMENTS")),
            },
            "--channel" if channel.is_none() => match args.get(index).map(String::as_str) {
                Some(value) if TRANSPORTS.contains(&value) => {
                    channel = Some(value.to_string());
                    index += 1;
                }
                Some(_) => return Err(Failure::new("BENCH_BAD_CHANNEL")),
                None => return Err(Failure::new("BENCH_BAD_ARGUMENTS")),
            },
            value if value.starts_with('-') => return Err(Failure::new("BENCH_BAD_ARGUMENTS")),
            value => positionals.push(value),
        }
    }
    let [command, target] = positionals.as_slice() else {
        return Err(Failure::new("BENCH_BAD_ARGUMENTS"));
    };
    if *command != "bench" {
        return Err(Failure::new("BENCH_BAD_ARGUMENTS"));
    }
    // 只接受真正的全 Node ID 或字面量 IP：不做名字解析，也不接受部分 ID。
    let target = parse_target(target).ok_or_else(|| Failure::new("BENCH_BAD_TARGET"))?;
    Ok(Args {
        socket: socket.unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET)),
        target,
        channel,
        json,
    })
}

/// 全 Node ID 交给 owner 时用小写（成员标识本来就是小写 hex）；字面量 IP 统一成标准写法。
fn parse_target(value: &str) -> Option<String> {
    if value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Some(value.to_ascii_lowercase());
    }
    value
        .parse::<IpAddr>()
        .ok()
        .map(|address| address.to_string())
}

fn lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

struct Started {
    run_id: String,
    peer: String,
}

fn start(args: &Args) -> Result<Started, Failure> {
    let mut command = json!({"op": "bench_start", "target": args.target.as_str()});
    if let Some(channel) = &args.channel {
        command["channel"] = json!(channel);
    }
    let value = control(&args.socket, &command)?;
    if value.get("event").and_then(Value::as_str) != Some("bench_started") {
        return Err(bad());
    }
    Ok(Started {
        run_id: run_id(&value)?,
        peer: node_id(&value, "peer")?,
    })
}

/// 发一条本地命令。明确拒绝与结果未知分开报告，调用方据此决定退出码，不重放。
fn control(socket: &Path, command: &Value) -> Result<Value, Failure> {
    let outcome = mesh_lab::service::runtime::control(socket, &command.to_string());
    let value = outcome.map_err(|error| {
        let code = match error {
            Error::Invalid("CONTROL_RESULT_UNKNOWN") => "CONTROL_RESULT_UNKNOWN",
            _ => "BENCH_CONTROL_FAILED",
        };
        Failure::new(code)
    })?;
    if value.get("event").and_then(Value::as_str) == Some("command_error") {
        return Err(Failure {
            code: "BENCH_CONTROL_REJECTED",
            reason: value
                .get("reason")
                .and_then(Value::as_str)
                .map(str::to_string),
        });
    }
    Ok(value)
}

/// 轮询到 `done` 或总时限。每次响应都核对 run 与对端，不把别的运行结果当成本次结果。
fn wait(args: &Args, started: &Started) -> Result<Report, Failure> {
    let deadline = Instant::now() + WAIT_LIMIT;
    loop {
        let command = json!({"op": "bench_status", "run_id": started.run_id.as_str()});
        let report = read_report(&control(&args.socket, &command)?, started)?;
        if report.done {
            return Ok(report);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Failure::new("BENCH_STATUS_TIMEOUT"));
        }
        thread::sleep(left.min(POLL_INTERVAL));
    }
}

struct Report {
    run_id: String,
    peer: String,
    done: bool,
    channels: Vec<Channel>,
}

fn read_report(value: &Value, started: &Started) -> Result<Report, Failure> {
    if value.get("event").and_then(Value::as_str) != Some("bench_status")
        || run_id(value)? != started.run_id
        || node_id(value, "peer")? != started.peer
    {
        return Err(bad());
    }
    let done = value.get("done").and_then(Value::as_bool).ok_or_else(bad)?;
    // 没完成时列表还没开始，按空处理；完成时必须是数组。
    let channels = if done {
        parse_channels(value)?
    } else {
        Vec::new()
    };
    Ok(Report {
        run_id: started.run_id.clone(),
        peer: started.peer.clone(),
        done,
        channels,
    })
}

fn parse_channels(value: &Value) -> Result<Vec<Channel>, Failure> {
    value
        .get("channels")
        .and_then(Value::as_array)
        .ok_or_else(bad)?
        .iter()
        .map(Channel::parse)
        .collect()
}

/// 一条已安装路径上的测速结果。没有样本的字段保持 `None`，不写 0。
/// 列表顺序沿用 owner 给出的顺序，CLI 不重排。`offered_mbps` 是投送到发送路径的
/// 负载速率，`receive` 是对端实际收到的唯一负载；两者含义不同，不能互相推算。
#[derive(serde::Serialize)]
struct Channel {
    path: String,
    transport: &'static str,
    next_hop: String,
    route: &'static str,
    status: &'static str,
    /// 这一轮停下来的原因；只有已完成测量的通道才有。
    #[serde(skip_serializing_if = "Option::is_none")]
    completed: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(rename = "rtt_ms", skip_serializing_if = "Option::is_none")]
    rtt: Option<Rtt>,
    /// 实际交给发送路径的负载与首块到末块窗口；没有可用窗口时不写 `window_ms`。
    sent: Sent,
    /// 投送到发送路径的负载速率，按首块到末块计时；缺省时不说明前向投送多少。
    #[serde(skip_serializing_if = "Option::is_none")]
    offered_mbps: Option<f64>,
    /// 发送块数与对端去重后收到块数之差，含收端损失。
    #[serde(skip_serializing_if = "Option::is_none")]
    lost_chunks: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    receive: Option<Receive>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reply: Option<Reply>,
}

/// 本端实际发出的唯一 Chunk 负载。`chunks` 是交给发送路径的次数，
/// 不等于对端收到的次数，也不等于传输层实际发出的帧数。
#[derive(serde::Serialize)]
struct Sent {
    bytes: u64,
    chunks: u64,
    /// 首个到末个 Chunk 之间的毫秒数；不足一毫秒时缺省。
    #[serde(skip_serializing_if = "Option::is_none")]
    window_ms: Option<u64>,
}

impl Sent {
    fn parse(value: &Value) -> Result<Self, Failure> {
        Ok(Self {
            bytes: count(value.get("bytes"))?,
            chunks: count(value.get("chunks"))?,
            window_ms: match value.get("window_ms") {
                None | Some(Value::Null) => None,
                Some(_) => Some(count(value.get("window_ms"))?),
            },
        })
    }
}

impl Channel {
    fn parse(value: &Value) -> Result<Self, Failure> {
        Ok(Self {
            path: hex_id(value, "path", 32)?,
            transport: choice(value, "transport", &TRANSPORTS)?,
            next_hop: node_id(value, "next_hop")?,
            route: choice(value, "route", &["direct", "relay"])?,
            status: choice(value, "status", &["ok", "failed"])?,
            completed: match value.get("completed") {
                None | Some(Value::Null) => None,
                Some(_) => Some(choice(
                    value,
                    "completed",
                    &[
                        "summary",
                        "no_summary",
                        "channel_timeout",
                        "run_timeout",
                        "send_error",
                    ],
                )?),
            },
            error: optional_text(value, "error")?,
            rtt: optional(value, "rtt_ms")?.map(Rtt::parse).transpose()?,
            sent: value
                .get("sent")
                .map(Sent::parse)
                .transpose()?
                .ok_or_else(bad)?,
            offered_mbps: optional_sample(value, "offered_mbps")?,
            lost_chunks: match value.get("lost_chunks") {
                None | Some(Value::Null) => None,
                Some(value) => Some(count(Some(value))?),
            },
            receive: optional(value, "receive")?
                .map(Receive::parse)
                .transpose()?,
            reply: optional(value, "reply")?.map(Reply::parse).transpose()?,
        })
    }
}

#[derive(serde::Serialize)]
struct Rtt {
    /// 没有应用探针样本时保持 `None`。
    #[serde(skip_serializing_if = "Option::is_none")]
    p50: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    p95: Option<f64>,
    /// 本轮发出的请求数。
    sent: u64,
    /// 收到应答的请求数。
    received: u64,
}

impl Rtt {
    fn parse(value: &Value) -> Result<Self, Failure> {
        Ok(Self {
            p50: optional_sample(value, "p50")?,
            p95: optional_sample(value, "p95")?,
            sent: count(value.get("sent"))?,
            received: count(value.get("received"))?,
        })
    }
}

#[derive(serde::Serialize)]
struct Receive {
    /// 序号去重后的 Chunk 负载字节，不含 Bench/DATA/HopAuth 与传输层重传。
    bytes: u64,
    /// 同一轮内序号唯一的 Chunk 数。
    packets: u64,
    /// 接收端测得的接收时长。
    elapsed_ms: u64,
    /// 本轮实际收到的负载速率，不是峰值，也不是链路容量。
    mbps: f64,
}

impl Receive {
    fn parse(value: &Value) -> Result<Self, Failure> {
        Ok(Self {
            bytes: count(value.get("bytes"))?,
            packets: count(value.get("packets"))?,
            elapsed_ms: count(value.get("elapsed_ms"))?,
            mbps: sample(value.get("mbps").ok_or_else(bad)?)?,
        })
    }
}

/// 回程方向：`transport`/`next_hop` 是本端在回程上实际观察到的入站末跳，
/// 不是对端的首跳；`varied` 表示同一轮内出现过多种回程入站。
#[derive(serde::Serialize)]
struct Reply {
    transport: &'static str,
    next_hop: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    varied: Option<bool>,
}

impl Reply {
    fn parse(value: &Value) -> Result<Self, Failure> {
        let varied = match value.get("varied") {
            None | Some(Value::Null) => None,
            Some(Value::Bool(varied)) => Some(*varied),
            Some(_) => return Err(bad()),
        };
        Ok(Self {
            transport: choice(value, "transport", &TRANSPORTS)?,
            next_hop: node_id(value, "next_hop")?,
            varied,
        })
    }
}

fn bad() -> Failure {
    Failure::new("BENCH_BAD_STATUS")
}

/// 可选的对象：缺键与 null 都表示这次没有这一项；其它形态由各自的解析拒绝。
fn optional<'a>(value: &'a Value, key: &str) -> Result<Option<&'a Value>, Failure> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => Ok(Some(value)),
    }
}

fn choice(value: &Value, key: &str, allowed: &[&'static str]) -> Result<&'static str, Failure> {
    let text = value.get(key).and_then(Value::as_str).ok_or_else(bad)?;
    allowed
        .iter()
        .copied()
        .find(|known| *known == text)
        .ok_or_else(bad)
}

fn hex_id(value: &Value, key: &str, digits: usize) -> Result<String, Failure> {
    let text = value.get(key).and_then(Value::as_str).ok_or_else(bad)?;
    if text.len() != digits || !lower_hex(text) {
        return Err(bad());
    }
    Ok(text.to_string())
}

fn node_id(value: &Value, key: &str) -> Result<String, Failure> {
    hex_id(value, key, 64)
}

/// 运行标识只要求小写偶数长度 hex：它由 owner 分配，CLI 不假定固定宽度。
fn run_id(value: &Value) -> Result<String, Failure> {
    let text = value
        .get("run_id")
        .and_then(Value::as_str)
        .ok_or_else(bad)?;
    // 只要求非空、偶数长度、小写 hex；位宽由 owner 决定。
    if text.is_empty() || !text.len().is_multiple_of(2) || !lower_hex(text) {
        return Err(bad());
    }
    Ok(text.to_string())
}

/// 可选的稳定文本：缺键或 null 是未知；给了就必须是稳定错误码形态。
fn optional_text(value: &Value, key: &str) -> Result<Option<String>, Failure> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if is_code(text) => Ok(Some(text.to_string())),
        Some(_) => Err(bad()),
    }
}

/// 非空可打印 ASCII，便于在两个终端上逐字比对。
fn is_code(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_graphic())
}

fn count(value: Option<&Value>) -> Result<u64, Failure> {
    value.and_then(Value::as_u64).ok_or_else(bad)
}

/// 可选的样本：缺键或 null 表示没有这个分位数，给了就必须是合法数值。
fn optional_sample(value: &Value, key: &str) -> Result<Option<f64>, Failure> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => sample(value).map(Some),
    }
}

/// 毫秒与吞吐都是非负有限数；NaN、负数和字符串都不当成样本。
fn sample(value: &Value) -> Result<f64, Failure> {
    value
        .as_f64()
        .filter(|number| number.is_finite() && *number >= 0.0)
        .ok_or_else(bad)
}

/// 每个通道都成功，并且都有 p50、p95 与接收吞吐，才算完整结果。
/// `offered_mbps` 不参与：它是投送量，不是收到的负载。
fn measured(channel: &Channel) -> bool {
    let rtt = channel.rtt.as_ref();
    channel.status == "ok"
        && rtt.is_some_and(|rtt| rtt.p50.is_some() && rtt.p95.is_some())
        && channel.receive.is_some()
}

fn milliseconds(value: Option<f64>) -> String {
    value.map_or_else(|| "unknown".to_string(), |value| format!("{value:.3}ms"))
}

/// 丢包率只由本次报告的发送与接收包数算出；没有发送样本时保持未知。
fn loss(rtt: &Rtt) -> String {
    if rtt.sent == 0 {
        return "unknown".to_string();
    }
    let received = rtt.received.min(rtt.sent);
    let loss = 1.0 - received as f64 / rtt.sent as f64;
    format!("{:.3}%", loss * 100.0)
}

fn write_text(args: &Args, report: &Report, out: &mut impl Write) -> std::io::Result<()> {
    let failures = report
        .channels
        .iter()
        .filter(|entry| entry.status == "failed")
        .count();
    writeln!(out, "interface: bee")?;
    writeln!(out, "  control socket: {}", args.socket.display())?;
    writeln!(out, "  command: bench")?;
    writeln!(out, "  target: {}", args.target)?;
    writeln!(
        out,
        "  channel: {}",
        args.channel.as_deref().unwrap_or("any")
    )?;
    writeln!(out, "  run: {}", report.run_id)?;
    writeln!(out, "  peer: {}", report.peer)?;
    writeln!(
        out,
        "  units: rtt_ms=milliseconds mbps=megabits_per_second; offered and receive count \
unique Chunk payload only"
    )?;
    writeln!(
        out,
        "  scope: one fixed forward round of at most 1 MiB in 1024 chunks, sent in \
batches of 16 to 64 without a fixed interval; both rates cover first block to last \
block, so a short window is not a steady state and neither number is link capacity"
    )?;
    writeln!(out)?;
    writeln!(
        out,
        "channels: {} (ok {}, failed {failures})",
        report.channels.len(),
        report.channels.len() - failures,
    )?;
    for channel in &report.channels {
        writeln!(out)?;
        writeln!(out, "path {}", channel.path)?;
        writeln!(out, "  transport: {}", channel.transport)?;
        writeln!(out, "  next hop: {}", channel.next_hop)?;
        writeln!(out, "  route: {}", channel.route)?;
        match &channel.error {
            Some(error) => writeln!(out, "  status: {} error={error}", channel.status)?,
            None => writeln!(out, "  status: {}", channel.status)?,
        }
        match &channel.completed {
            Some(completed) => writeln!(out, "  completed: {completed}")?,
            None => writeln!(out, "  completed: still running")?,
        }
        match &channel.rtt {
            Some(rtt) => writeln!(
                out,
                "  rtt: p50={} p95={} sent={} received={} loss={} (per request sent)",
                milliseconds(rtt.p50),
                milliseconds(rtt.p95),
                rtt.sent,
                rtt.received,
                loss(rtt),
            )?,
            None => writeln!(out, "  rtt: unavailable")?,
        }
        match channel.sent.window_ms {
            Some(window) => writeln!(
                out,
                "  sent: {} chunks, {} unique payload bytes, first to last block {}ms",
                channel.sent.chunks, channel.sent.bytes, window,
            )?,
            None => writeln!(
                out,
                "  sent: {} chunks, {} unique payload bytes, first to last block under 1ms \
or unmeasured",
                channel.sent.chunks, channel.sent.bytes,
            )?,
        }
        match channel.lost_chunks {
            Some(lost) => writeln!(
                out,
                "  lost: {lost} chunks not counted by the peer (loss or arrived after its \
receive window closed)",
            )?,
            None => writeln!(out, "  lost: unknown until the peer reports")?,
        }
        match channel.offered_mbps {
            Some(offered) => writeln!(
                out,
                "  offered: {offered:.3} Mbps of Chunk payload handed to the send path, \
over the first to last block"
            )?,
            None => writeln!(out, "  offered: unspecified")?,
        }
        match &channel.receive {
            Some(receive) => writeln!(
                out,
                "  receive: {} unique payload bytes, {} chunks, {}ms, {:.3} Mbps payload arrived",
                receive.bytes, receive.packets, receive.elapsed_ms, receive.mbps,
            )?,
            None => writeln!(out, "  receive: unavailable")?,
        }
        if let Some(reply) = &channel.reply {
            // 这一项始终是本端观察到的回程入站末跳，不是对端的首跳。
            match reply.varied {
                Some(varied) => writeln!(
                    out,
                    "  reply: {} inbound last hop {} at this member (varied={})",
                    reply.transport, reply.next_hop, varied,
                )?,
                None => writeln!(
                    out,
                    "  reply: {} inbound last hop {} at this member",
                    reply.transport, reply.next_hop,
                )?,
            }
        }
    }
    Ok(())
}

/// 固定声明字段：单位不是本地化文本，也不随运行变化。
/// 吞吐字段只计 Chunk 负载字节，不含 Bench/DATA/HopAuth 与传输层重传。
#[derive(Clone, Copy, serde::Serialize)]
struct Units {
    rtt_ms: &'static str,
    /// 投送到发送路径的负载速率，与实测接收速率不是同一个量。
    offered_mbps: &'static str,
    receive: ReceiveUnits,
}

#[derive(Clone, Copy, serde::Serialize)]
struct ReceiveUnits {
    bytes: &'static str,
    packets: &'static str,
    elapsed_ms: &'static str,
    mbps: &'static str,
}

const UNITS: Units = Units {
    rtt_ms: "milliseconds",
    offered_mbps: "payload_megabits_per_second_handed_to_the_send_path_between_first_and_last_block",
    receive: ReceiveUnits {
        bytes: "unique_payload_bytes_excluding_bee_and_transport_headers",
        packets: "unique_payload_chunks",
        elapsed_ms: "milliseconds_between_first_and_last_received_block",
        mbps: "payload_megabits_per_second_actually_received_between_first_and_last_block",
    },
};

#[derive(serde::Serialize)]
struct Document<'a> {
    schema: &'static str,
    /// 与 owner 的响应事件同名，消费方可以用同一份文档处理两段。
    event: &'static str,
    command: &'static str,
    control_socket: String,
    /// 已规范化的目标：小写全 Node ID 或标准写法的字面量 IP。
    target: &'a str,
    /// 只测单一通道时给出；缺省表示 owner 自行选择当前可用通道。
    #[serde(skip_serializing_if = "Option::is_none")]
    channel: Option<&'a str>,
    run_id: &'a str,
    peer: &'a str,
    done: bool,
    units: Units,
    channels: &'a [Channel],
}

fn document<'a>(args: &'a Args, report: &'a Report) -> Document<'a> {
    Document {
        schema: SCHEMA,
        event: "bench_status",
        command: "bench",
        control_socket: args.socket.display().to_string(),
        target: &args.target,
        channel: args.channel.as_deref(),
        run_id: &report.run_id,
        peer: &report.peer,
        done: report.done,
        units: UNITS,
        channels: &report.channels,
    }
}

fn write_json(args: &Args, report: &Report, out: &mut impl Write) -> std::io::Result<()> {
    // 一行纯 JSON；字段顺序由 `Document` 的声明给出。
    let line = serde_json::to_string(&document(args, report))
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
    writeln!(out, "{line}")
}

/// 子命令帮助：用法与 `COMMANDS` 里同一项一致，退出码与这里的分档一致。
pub fn help_text() -> String {
    format!(
        "Bee Mesh

Usage:
  mesh-lab bench [--channel udp4|udp6|tcp4|tcp6] [--json] [--socket <path>] <NodeID|IPv4|IPv6>

Measure how one permitted member answers over the paths this member already installed.
The target is a full node ID or a literal IPv4/IPv6 address; names are not resolved.
The daemon stops measuring after 30 seconds and this command waits up to 35 seconds.

What the report means:
  rtt            application probe round trips of this member; sent/received count
                 requests in this round
  bytes / mbps   unique Chunk payload only, excluding Bench, DATA, HopAuth and
                 transport retransmits; not wire bytes and not a peak
  sent           Chunk payload this member actually handed to the send path, with
                 the first-to-last-block window; every sequence is sent once
  offered_mbps   that same payload as a rate over the first-to-last-block window
  receive        the same payload as counted by the peer, deduplicated by sequence,
                 timed on the peer from its first to its last received block
  lost_chunks    sent chunks minus counted chunks; includes real loss and chunks
                 that arrived after the peer closed its receive window
  completed      why the channel stopped: summary, no_summary, channel_timeout,
                 run_timeout or send_error; no_summary means the peer never
                 answered and no receive number is reported
  reply          the return direction's inbound last hop observed by this member;
                 it is not the peer's first hop
  reply.varied   the same round saw more than one return inbound last hop

Both rates cover one short window (at most 1 MiB in up to 1024 blocks). Treat them
as repeatable numbers for this pair and path, not as a steady-state ceiling and not
as link capacity; a run that finishes in under a millisecond reports no rate.

Options:
  --channel NAME         Measure only one transport: udp4, udp6, tcp4 or tcp6
  --json                 Print one {SCHEMA} document on a single line
  --socket PATH          Local control socket (default {DEFAULT_SOCKET})
  -h, --help             Show help for this command or subcommand
  --version              Show build version and source identity

Exit status:
  0  measured and complete
  1  local failure, including no answer within 35 seconds
  2  bad arguments
  3  rejected by the daemon
  4  result unknown after submission
  5  measured, but a channel failed or a sample is missing
"
    )
}
