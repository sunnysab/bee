//! `bench` 的参数解析、本地命令提交与结果呈现。
//!
//! 只通过本地控制入口提交 `bench_start`/`bench_status`：不在 CLI 侧建路径、发探针、
//! 做名字解析或推算指标。owner 的 `command_error` 转成本命令自己的稳定错误码，退出码由
//! `Failure::exit` 给出；一次提交后不重放。
//!
//! 没取得 p50、p95 或接收吞吐的通道按不完整交付：输出不写 0 或推算值，命令以非零退出码
//! 结束。两项速率必须分开读：`offered_mbps` 是固定前向测试投送到发送路径的负载速率，
//! `receive` 是对端实际收到的唯一负载；两者都只计 Chunk 负载，都按首块到末块计时，
//! 达到有限负载不等于峰值，更不是链路容量。`sent` 是本端实际发出的字节与块数，
//! `lost_chunks` 是两者之差，同时包含真丢包与收端窗口关闭后才到、因此未计入的块。
//! `completed` 给出这一轮停下来的原因。`reply` 是本端在回程上观察到的入站末跳，
//! 不是对端的首跳。
use crate::cli::diagnostic::Exit;
use bee_core::Error;
use serde_json::{Value, json};
use std::{
    io::Write,
    net::IpAddr,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

/// 轮询间隔远短于 daemon 的单项时限；总等待覆盖 节点的 25 秒上限。
const POLL_INTERVAL: Duration = Duration::from_millis(250);
const WAIT_LIMIT: Duration = Duration::from_secs(35);
/// 输出格式的固定版本；字段增删必须换版本。
const SCHEMA: &str = "bee.bench.v1";
/// 与 `path_metrics_transport_order` 一致的顺序，也是唯一接受的通道名。
const TRANSPORTS: [&str; 4] = bee_core::transport::TransportKind::NAMES;

#[derive(Debug, thiserror::Error)]
pub enum Failure {
    #[error("{0}")]
    ControlUnknown(#[source] Error),
    #[error("BENCH_CONTROL_FAILED")]
    Control(#[source] Error),
    #[error("BENCH_CONTROL_REJECTED: {0}")]
    Rejected(String),
    #[error("BENCH_CONTROL_REJECTED")]
    RejectedWithoutReason,
    #[error("BENCH_INCOMPLETE: {0}")]
    Incomplete(String),
    #[error("BENCH_OUTPUT_FAILED: {0}")]
    Output(#[source] std::io::Error),
    #[error("BENCH_STATUS_TIMEOUT")]
    StatusTimeout,
    #[error("BENCH_BAD_STATUS")]
    BadStatus,
}

impl Failure {
    fn control(error: Error) -> Self {
        if matches!(error, Error::OutcomeUnknown { .. }) {
            Self::ControlUnknown(error)
        } else {
            Self::Control(error)
        }
    }

    fn rejected(reason: Option<String>) -> Self {
        match reason {
            Some(reason) => Self::Rejected(reason),
            None => Self::RejectedWithoutReason,
        }
    }

    fn code(&self) -> &str {
        match self {
            Self::ControlUnknown(error) | Self::Control(error) => {
                crate::cli::diagnostic::hint_key(error).unwrap_or("BENCH_CONTROL_FAILED")
            }
            Self::Rejected(reason) => reason.as_str(),
            Self::RejectedWithoutReason => "BENCH_CONTROL_REJECTED",
            Self::Incomplete(_) => "BENCH_INCOMPLETE",
            Self::Output(_) => "BENCH_OUTPUT_FAILED",
            Self::StatusTimeout => "BENCH_STATUS_TIMEOUT",
            Self::BadStatus => "BENCH_BAD_STATUS",
        }
    }

    pub fn exit(&self) -> Exit {
        match self {
            Self::Rejected(_) | Self::RejectedWithoutReason => Exit::Rejected,
            Self::ControlUnknown(_) => Exit::Unknown,
            Self::Incomplete(_) => Exit::Incomplete,
            _ => Exit::Failure,
        }
    }
}

pub(crate) fn run(mut args: Args) -> std::process::ExitCode {
    args.target = match parse_target(&args.target) {
        Ok(target) => target,
        Err(message) => {
            eprintln!("{message}");
            return Exit::Usage.process();
        }
    };
    args.control.with_member(|socket| {
        finish(Measurement {
            socket,
            target: args.target,
            channel: args.channel,
            json: args.json,
        })
    })
}

struct Measurement {
    socket: PathBuf,
    target: String,
    channel: Option<String>,
    json: bool,
}

fn finish(args: Measurement) -> std::process::ExitCode {
    match measure(&args) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("BENCH_FAILED: {error}");
            crate::cli::diagnostic::print_hint(error.code());
            error.exit().process()
        }
    }
}

fn measure(args: &Measurement) -> Result<(), Failure> {
    let started = start(args)?;
    let mut report = wait(args, &started)?;
    // 指定了单一通道时只呈现出那种传输的结果；其它传输不属于本次请求。
    if let Some(channel) = &args.channel {
        report
            .channels
            .retain(|entry| entry.transport == channel.as_str());
    }
    let mut out = std::io::stdout().lock();
    let written = if args.json {
        write_json(args, &report, &mut out)
    } else {
        write_text(args, &report, &mut out)
    };
    written.map_err(Failure::Output)?;
    // 完整结果已经交付；失败通道或缺失样本只影响退出码，不改成另一份报告。
    match shortfall(&report, args.channel.as_deref()) {
        Some(reason) => Err(Failure::Incomplete(reason)),
        None => Ok(()),
    }
}

/// 不完整的摘要：逐个写出失败或缺指标的通道，便于直接定位。
fn shortfall(report: &Report, channel: Option<&str>) -> Option<String> {
    if report.channels.is_empty() {
        return Some(match channel {
            Some(channel) => format!("未测得 {channel} 通道数据"),
            None => "未测得可用通道数据".to_string(),
        });
    }
    let reasons: Vec<String> = report
        .channels
        .iter()
        .filter(|entry| !measured(entry))
        .map(describe)
        .collect();
    (!reasons.is_empty()).then(|| reasons.join("，"))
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
        missing.push("接收速率");
    }
    let mut text = format!(
        "{}/{} {}",
        channel.path,
        channel.transport,
        channel.outcome()
    );
    if let Some(error) = &channel.error {
        text.push_str(&format!(" ({error})"));
    }
    if !missing.is_empty() {
        text.push_str(&format!("，缺少{}", missing.join("、")));
    }
    text
}

/// 沿已建立的路径测量到授权成员的吞吐量
#[derive(clap::Args)]
#[command(
    after_help = "单个通道最多测量 5 秒，整轮最多 25 秒，命令最多等待 35 秒。每轮单向发送至多 1024 块，共 1 MiB。
速率按首块至末块计时，窗口不足 1 毫秒时不报告速率。短时结果不能代表链路容量。

指标只统计去重后的数据块载荷，不计协议头和传输层重传。
  rtt            本端应用层请求的往返时间，sent 和 received 为本轮请求计数
  sent           本端交给发送路径的载荷，每个序号发送一次
  offered_mbps   发送窗口内的投送速率
  receive        对端按序号去重的载荷与接收窗口内的速率
  lost_chunks    发送与接收的块数差，含丢包和接收窗口关闭后抵达的块
  completed      结束原因，no_summary 表示未收到对端摘要，无法报告接收值
  reply          本端观察到的回程末跳，varied 表示本轮出现过多个末跳

退出码
  0  测量完整      1  本地失败或等待超时    2  参数错误
  3  成员拒绝      4  提交后结果未知        5  通道失败或样本不完整"
)]
pub(crate) struct Args {
    #[command(flatten)]
    control: crate::cli::Endpoint,
    /// 完整节点 ID 或 IPv4、IPv6 地址，不解析名称
    #[arg(value_name = "NODE_ID|IP")]
    target: String,
    /// 仅测量指定传输通道，默认依次测量可用通道
    #[arg(long, value_parser = TRANSPORTS)]
    channel: Option<String>,
    /// 输出单行 bee.bench.v1 JSON
    #[arg(long)]
    json: bool,
}

/// 全 Node ID 交给 owner 时用小写（成员标识本来就是小写 hex）；字面量 IP 统一成标准写法。
fn parse_target(value: &str) -> Result<String, &'static str> {
    if value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Ok(value.to_ascii_lowercase());
    }
    value
        .parse::<IpAddr>()
        .map(|address| address.to_string())
        .map_err(|_| "BENCH_BAD_TARGET：请指定完整节点 ID 或 IP 地址")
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

fn start(args: &Measurement) -> Result<Started, Failure> {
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
    let value =
        bee_apiary_client::control(socket, &command.to_string()).map_err(Failure::control)?;
    if value.get("event").and_then(Value::as_str) == Some("command_error") {
        return Err(Failure::rejected(
            value
                .get("reason")
                .and_then(Value::as_str)
                .map(str::to_owned),
        ));
    }
    Ok(value)
}

/// 轮询到 `done` 或总时限。每次响应都核对 run 与对端，不把别的运行结果当成本次结果。
fn wait(args: &Measurement, started: &Started) -> Result<Report, Failure> {
    let deadline = Instant::now() + WAIT_LIMIT;
    loop {
        let command = json!({"op": "bench_status", "run_id": started.run_id.as_str()});
        let report = read_report(&control(&args.socket, &command)?, started)?;
        if report.done {
            return Ok(report);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Failure::StatusTimeout);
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

#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum Route {
    Direct,
    Relay,
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Ok,
    Failed,
}

#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum Completion {
    Summary,
    NoSummary,
    ChannelTimeout,
    RunTimeout,
    SendError,
}

/// 一条已安装路径上的测速结果。没有样本的字段保持 `None`，不写 0。
/// 列表顺序沿用 owner 给出的顺序，CLI 不重排。`offered_mbps` 是投送到发送路径的
/// 负载速率，`receive` 是对端实际收到的唯一负载；两者含义不同，不能互相推算。
#[derive(serde::Serialize)]
struct Channel {
    path: String,
    transport: &'static str,
    next_hop: String,
    route: Route,
    status: Status,
    /// 这一轮停下来的原因；只有已完成测量的通道才有。
    #[serde(skip_serializing_if = "Option::is_none")]
    completed: Option<Completion>,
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
    fn outcome(&self) -> &'static str {
        match self.status {
            Status::Failed => "失败",
            Status::Ok if measured(self) => "完成",
            Status::Ok => "样本不完整",
        }
    }

    fn parse(value: &Value) -> Result<Self, Failure> {
        Ok(Self {
            path: hex_id(value, "path", 32)?,
            transport: choice(value, "transport", &TRANSPORTS)?,
            next_hop: node_id(value, "next_hop")?,
            route: serde::Deserialize::deserialize(&value["route"]).map_err(|_| bad())?,
            status: serde::Deserialize::deserialize(&value["status"]).map_err(|_| bad())?,
            completed: serde::Deserialize::deserialize(&value["completed"]).map_err(|_| bad())?,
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
    Failure::BadStatus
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
    channel.status == Status::Ok
        && rtt.is_some_and(|rtt| rtt.p50.is_some() && rtt.p95.is_some())
        && channel.receive.is_some()
}

fn milliseconds(value: Option<f64>) -> String {
    value.map_or_else(|| "未知".to_string(), |value| format!("{value:.3} ms"))
}

/// 丢包率只由本次报告的发送与接收包数算出；没有发送样本时保持未知。
fn loss(rtt: &Rtt) -> String {
    if rtt.sent == 0 {
        return "未知".to_string();
    }
    let received = rtt.received.min(rtt.sent);
    let loss = 1.0 - received as f64 / rtt.sent as f64;
    format!("{:.3}%", loss * 100.0)
}

fn write_text(args: &Measurement, report: &Report, out: &mut impl Write) -> std::io::Result<()> {
    let failures = report
        .channels
        .iter()
        .filter(|c| c.status == Status::Failed)
        .count();
    let complete = report.channels.iter().filter(|c| measured(c)).count();
    let total = report.channels.len();
    writeln!(out, "Bee 成员测速")?;
    writeln!(out, "  控制入口  {}", args.socket.display())?;
    writeln!(out, "  测速目标  {}", args.target)?;
    writeln!(out, "  对端节点  {}", report.peer)?;
    writeln!(out, "  测速编号  {}", report.run_id)?;
    writeln!(
        out,
        "  指定通道  {}",
        args.channel.as_deref().unwrap_or("全部可用通道")
    )?;
    writeln!(
        out,
        "  测量结果  共 {total} 条，完整 {complete}，失败 {failures}，样本不完整 {}",
        total - complete - failures
    )?;
    writeln!(
        out,
        "每条路径单向发送最多 1024 块，共 1 MiB。速率按首末块之间的有效载荷计算，短时结果不代表链路容量。"
    )?;
    for channel in &report.channels {
        let route = match channel.route {
            Route::Direct => "直连",
            Route::Relay => "中继",
        };
        let completion = match channel.completed {
            Some(Completion::Summary) => "收到对端摘要",
            Some(Completion::NoSummary) => "未收到对端摘要",
            Some(Completion::ChannelTimeout) => "通道超时",
            Some(Completion::RunTimeout) => "整轮超时",
            Some(Completion::SendError) => "发送失败",
            None => "未报告结束原因",
        };
        writeln!(
            out,
            "\n路径  {}（{}，{}）",
            channel.path, channel.transport, route
        )?;
        writeln!(out, "  下一跳  {}", channel.next_hop)?;
        write!(out, "  结果  {}，{completion}", channel.outcome())?;
        if let Some(error) = &channel.error {
            write!(out, "（{error}）")?;
        }
        writeln!(out)?;
        match &channel.rtt {
            Some(rtt) => writeln!(
                out,
                "  往返时间  p50={} p95={}，请求 {} 次，收到 {} 次应答，探测丢包率 {}",
                milliseconds(rtt.p50),
                milliseconds(rtt.p95),
                rtt.sent,
                rtt.received,
                loss(rtt)
            )?,
            None => writeln!(out, "  往返时间  暂无样本")?,
        }
        write!(
            out,
            "  本端发送  {} 块，{} 字节",
            channel.sent.chunks, channel.sent.bytes
        )?;
        match channel.sent.window_ms {
            Some(window) => writeln!(out, "，发送窗口 {window} ms")?,
            None => writeln!(out, "，发送窗口不足 1 ms 或未测得")?,
        }
        match channel.offered_mbps {
            Some(rate) => writeln!(out, "  投送速率  {rate:.3} Mbps")?,
            None => writeln!(out, "  投送速率  未测得")?,
        }
        match &channel.receive {
            Some(receive) => writeln!(
                out,
                "  对端接收  {} 块，{} 字节，接收窗口 {} ms，实收速率 {:.3} Mbps",
                receive.packets, receive.bytes, receive.elapsed_ms, receive.mbps
            )?,
            None => writeln!(out, "  对端接收  未测得接收速率")?,
        }
        match channel.lost_chunks {
            Some(lost) => writeln!(
                out,
                "  未计入接收  {lost} 块（含丢失和接收窗口关闭后抵达的块）"
            )?,
            None => writeln!(out, "  未计入接收  未知")?,
        }
        if let Some(reply) = &channel.reply {
            write!(out, "  回程末跳  {} {}", reply.transport, reply.next_hop)?;
            if let Some(varied) = reply.varied {
                write!(
                    out,
                    "（{}）",
                    if varied {
                        "本轮有变化"
                    } else {
                        "本轮未变"
                    }
                )?;
            }
            writeln!(out)?;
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

fn document<'a>(args: &'a Measurement, report: &'a Report) -> Document<'a> {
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

fn write_json(args: &Measurement, report: &Report, out: &mut impl Write) -> std::io::Result<()> {
    // 一行纯 JSON；字段顺序由 `Document` 的声明给出。
    let line = serde_json::to_string(&document(args, report))
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
    writeln!(out, "{line}")
}
