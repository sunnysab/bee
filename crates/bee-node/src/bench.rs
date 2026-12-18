//! 成员测速的有界状态；发送、身份验证和路径权限由 Node 调用方执行。
//!
//! 每轮是一条固定前向负载：最多 1 MiB、1024 个 1 KiB 的 Chunk，总量、序号与消息编码沿用
//! wire v1，旧接收端仍能接受。Chunk 按批次发送，批次上限只约束一次 owner poll 的工作量和
//! 背压，批次之间没有固定间隔；末块之后先留一小段排空时间再发 End。
//!
//! 发送端与接收端都只按首块到末块这段窗口计时。时长在线上以整毫秒传，窗口不足一毫秒时
//! 不给速率；短窗口不是稳态结果，也不是链路容量。
#[cfg(target_os = "linux")]
use crate::management_rpc::{
    BenchMeasurement, BenchMeasurementStatus, BenchReceive, BenchReply, BenchRoute, BenchRtt,
    BenchRunState, BenchSent, BenchStatus,
};
use crate::{IngressMode, Node, ReadyTransport, TransportKind};
use bee_core::RpcFailure;
use bee_core::{EpochId, Error, NodeId, Result};
use bee_wire::bench::{BenchMessage, MAX_CHUNK, Receive};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

pub(crate) fn channel(name: &str) -> Result<TransportKind> {
    Ok(TransportKind::from_name(name).ok_or(RpcFailure::BenchBadChannel)?)
}

const MAX_CHANNELS: usize = 4;
const MAX_RECEIVERS: usize = 16;
const MAX_PACKETS: u16 = 1024;
const CHUNK_BYTES: usize = 1024;
// The forward load is exactly one bounded run: every Chunk fits the wire codec and the
// advertised byte budget is derived from the same packet/chunk pair the sender uses.
const _: () = assert!(CHUNK_BYTES <= MAX_CHUNK);
const MAX_BYTES: u32 = CHUNK_BYTES as u32 * MAX_PACKETS as u32;
const RECEIVE_MS: u16 = 2_000;
const RUN_MS: u64 = 25_000;
const CHANNEL_MS: u64 = 5_000;
const PING_INTERVAL_MS: u64 = 40;
const PINGS: u32 = 8;
const REPLY_INTERVAL_MS: u64 = 20;
/// 批次数阶：已发块数小于 16 时一批 16 帧，小于 64 时一批 32 帧，之后一批 64 帧。
const CHUNK_BATCH_LIMITS: [u32; 3] = [16, 32, 64];
/// 末块之后留给接收端的排空时间，到点才发 End。
const DRAIN_MS: u64 = 20;
/// 等待 Summary 的时长；超时后按有限次数重发 End。
const SUMMARY_WAIT_MS: u64 = 150;
/// 每轮 End 的最多发送次数；只用于 UDP 丢包后的重摘要。
const END_ATTEMPTS: u8 = 3;
/// 每轮 End 的最多答复次数。
const SUMMARY_ANSWERS: u8 = 3;
/// 答复过 Summary 之后仍保留接收记录多久，供有限次重摘要。
const SUMMARY_RETAIN_MS: u64 = 500;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// 一个批次内的 Chunk 上限：只约束一次 owner poll 的工作量，不按每秒计。
fn chunk_batch(chunks: u32) -> usize {
    let step = if chunks < 16 {
        0
    } else if chunks < 64 {
        1
    } else {
        2
    };
    CHUNK_BATCH_LIMITS[step] as usize
}

/// 每次发包前由 Node 重新解析并比较；租约可续期，其余字段须保持一致。
pub(crate) fn same_transport(expected: &ReadyTransport, actual: &ReadyTransport) -> bool {
    expected.path == actual.path
        && expected.peer == actual.peer
        && expected.epoch == actual.epoch
        && expected.next_hop == actual.next_hop
        && expected.hop_epoch == actual.hop_epoch
        && expected.generation == actual.generation
        && expected.label == actual.label
        && expected.socket == actual.socket
        && expected.kind == actual.kind
        && expected.local_addr == actual.local_addr
        && expected.remote_addr == actual.remote_addr
}

/// 使用固定的 READY 路径发送；受管网络的内层 IP ACL 无等价诊断权限时拒绝。
impl Node {
    pub(crate) fn send_bench_locked(
        &mut self,
        expected: &ReadyTransport,
        message: &BenchMessage,
        now: u64,
    ) -> Result<()> {
        self.native_operation(|node| node.send_bench_locked_active(expected, message, now))
    }

    fn send_bench_locked_active(
        &mut self,
        expected: &ReadyTransport,
        message: &BenchMessage,
        now: u64,
    ) -> Result<()> {
        self.check_native()?;
        self.check_member_lease(expected.peer, now, true)?;
        self.check_bench_access(expected.peer, now)?;
        let actual = self.path_transport(expected.path, expected.remote_addr.is_ipv6(), now)?;
        if !same_transport(expected, &actual) {
            return Err(Error::Rpc(RpcFailure::BenchPathChanged));
        }
        let route = self.path_runtime.paths.route(expected.path, now / 1000)?;
        let IngressMode::HopAuth { epoch } = route.mode else {
            return Err(Error::Invalid("HOP_AUTH_REQUIRED"));
        };
        if self.access_gate.management_view.is_some() {
            self.access_gate.check_management_hops(
                self.path_runtime
                    .paths
                    .hops(expected.path)
                    .ok_or(Error::Invalid("MANAGEMENT_UNKNOWN_PATH"))?,
                now,
            )?;
        }
        let endpoint =
            self.ready_data_endpoint(route.next, now, Some(expected.remote_addr.is_ipv6()))?;
        let budget = self.effective_frame_budget(expected.path, route, endpoint, now)?;
        let mut frame = self
            .session_engine
            .sessions
            .get(&(route.peer, route.epoch))
            .ok_or(Error::Invalid("SESSION_NOT_FOUND"))?
            .encrypt_bench(message, route.label, 16, now / 1000)?;
        let key = self
            .session_engine
            .hop_keys
            .get(&(route.next, epoch))
            .ok_or(Error::Invalid("HOP_KEY_NOT_FOUND"))?;
        let tag = key.send.tag(expected.path, route.generation, &frame)?;
        frame.extend(tag);
        if frame.len() > budget {
            return Err(Error::Transport(bee_core::TransportError::PathMtuExceeded));
        }
        self.transmit_on(
            route.next,
            endpoint,
            &frame,
            now,
            Some((expected.path, route.mode)),
        )?;
        self.stats.sent_data += 1;
        Ok(())
    }
}

/// 本端观察到的回程入站末跳和外层传输，不代表对端首跳。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReplyPath {
    pub transport: TransportKind,
    pub next_hop: NodeId,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Ping,
    Begin,
    Chunk,
    /// 末块已发出，等接收端排空后再发 End。
    Drain,
    /// 已发 End，等待 Summary；超时按 `END_ATTEMPTS` 有限重发。
    Wait,
    Done,
}

/// 通道停下来的稳定原因，原样进入状态 JSON 的 `completed`。
#[derive(Clone, Copy)]
enum Stop {
    /// 收到对端 Summary。
    Summary,
    /// End 重发用尽仍无 Summary。
    NoSummary,
    /// 5 秒的单通道上限。
    ChannelTimeout,
    /// 25 秒的整轮上限。
    RunTimeout,
    /// 发送闭包报告失败：路径变化、权限、MTU 或传输错误。
    SendError,
}

impl Stop {
    fn code(self) -> &'static str {
        match self {
            Self::Summary => "summary",
            Self::NoSummary => "no_summary",
            Self::ChannelTimeout => "channel_timeout",
            Self::RunTimeout => "run_timeout",
            Self::SendError => "send_error",
        }
    }
}

struct Channel {
    path: ReadyTransport,
    wire_run: u32,
    phase: Phase,
    started: u64,
    next_send: u64,
    ping_sent: u32,
    ping_times: BTreeMap<u32, Instant>,
    rtts: Vec<f64>,
    chunks: u32,
    bytes: u32,
    /// 首个与末个 Chunk 发出的时刻；发送速率只用这段窗口。
    first_block: Option<Instant>,
    last_block: Option<Instant>,
    /// 已发出的 End 次数，用于有限次重摘要。
    end_attempts: u8,
    receive: Option<(u32, u16, u16)>,
    reply: Option<ReplyPath>,
    reply_varied: bool,
    completed: Option<Stop>,
    error: Option<&'static str>,
}

impl Channel {
    /// 记录停止原因并进入 `Done`；重复调用保留第一次的原因。
    fn complete(&mut self, reason: Stop) {
        self.completed.get_or_insert(reason);
        self.phase = Phase::Done;
    }

    fn fail(&mut self, error: &'static str, reason: Stop) {
        self.error.get_or_insert(error);
        self.complete(reason);
    }

    /// 首块到末块的毫秒数；不足一毫秒或没有两个样本时为 `None`。
    fn send_window(&self) -> Option<Duration> {
        let elapsed = self.last_block?.duration_since(self.first_block?);
        (!elapsed.is_zero()).then_some(elapsed)
    }

    fn send_window_ms(&self) -> Option<u64> {
        let millis = self.send_window()?.as_millis() as u64;
        (millis != 0).then_some(millis)
    }
}

struct Run {
    id: u32,
    peer: NodeId,
    started: u64,
    current: usize,
    channels: Vec<Channel>,
}

struct Receiver {
    peer: NodeId,
    epoch: EpochId,
    run: u32,
    deadline: u64,
    receive: Receive,
    /// 首个与末个计入的新 Chunk 到达时刻；接收吞吐只在这段窗口内计。
    first: Option<Instant>,
    last: Option<Instant>,
    /// 已答复的 Summary 次数，用于有限次重摘要。
    answers: u8,
    /// 收到 End 后关闭接收窗口，之后到达的 Chunk 不再计入。
    closed: bool,
}

impl Receiver {
    /// 首块到末块的毫秒数；不足一毫秒或没有两个样本时为 0，即线上的“未测到时长”。
    fn window_ms(&self) -> u16 {
        match (self.first, self.last) {
            (Some(first), Some(last)) => last
                .duration_since(first)
                .as_millis()
                .min(u128::from(RECEIVE_MS)) as u16,
            _ => 0,
        }
    }
}

/// End 只报告本端实际发出的负载与首块到末块的时长；0 表示没有可用窗口。
fn end_message(channel: &Channel) -> BenchMessage {
    BenchMessage::End {
        run: channel.wire_run,
        sent_bytes: channel.bytes,
        elapsed_ms: channel
            .send_window_ms()
            .unwrap_or(0)
            .min(u64::from(u32::MAX)) as u32,
    }
}

impl Node {
    fn check_bench_access(&self, peer: NodeId, now: u64) -> Result<()> {
        if self.member_firewall_configured() {
            return Err(Error::Rpc(RpcFailure::BenchManagedIpPolicyRequired));
        }
        // 所有测速阶段都依赖回包，两端必须互相具备成员数据权限。
        self.check_management_access(peer, true, Some(now))?;
        self.check_management_access(peer, false, Some(now))?;
        self.access_gate.check_bench_ip_policy(self.id(), peer, now)
    }

    pub(crate) fn bench_resolve(&self, address: std::net::IpAddr, now: u64) -> Result<NodeId> {
        let view = self
            .address_view()
            .ok_or(Error::Rpc(RpcFailure::BenchAddressUnconfirmed))?;
        let peer = view
            .entries
            .iter()
            .find(|entry| {
                entry.address == address
                    && entry.kind != bee_core::management::AddressClaimKind::Guest
            })
            .map(|entry| entry.node)
            .ok_or(Error::Rpc(RpcFailure::BenchAddressUnknownOrConflict))?;
        if peer == self.id() {
            return Err(Error::Invalid("BAD_ENDPOINT"));
        }
        self.check_member_lease(self.id(), now, true)?;
        self.check_member_lease(peer, now, true)?;
        Ok(peer)
    }

    pub(crate) fn bench_start(
        &mut self,
        peer: NodeId,
        requested: Option<TransportKind>,
        now: u64,
    ) -> Result<Value> {
        if peer == self.id()
            || !self.trust.member(&peer)?.data
            || !self.trust.member(&self.id())?.data
        {
            return Err(Error::Rpc(RpcFailure::DataDenied));
        }
        self.check_native()?;
        self.check_member_lease(self.id(), now, true)?;
        self.check_member_lease(peer, now, true)?;
        self.check_bench_access(peer, now)?;
        let mut paths = self.bench_paths(peer, now);
        paths.sort_by_key(|path| (path.kind.index(), path.path));
        if let Some(kind) = requested {
            paths.retain(|path| path.kind == kind);
        }
        if paths.is_empty() {
            let failure = if requested.is_some() {
                RpcFailure::BenchChannelUnavailable
            } else {
                RpcFailure::BenchNoReadyPath
            };
            return Err(failure.into());
        }
        if paths.iter().any(|path| {
            !self
                .session_engine
                .sessions
                .get(&(peer, path.epoch))
                .is_some_and(|session| session.bench_enabled())
        }) {
            return Err(Error::Rpc(RpcFailure::BenchUnsupported));
        }
        paths.truncate(MAX_CHANNELS);
        let id = u32::from_be_bytes(bee_core::random::<4>()?);
        let mut selected = Vec::with_capacity(paths.len());
        for path in paths {
            let wire_run = u32::from_be_bytes(bee_core::random::<4>()?);
            selected.push((path, wire_run));
        }
        self.bench.start(id, peer, selected, now)?;
        Ok(json!({"event":"bench_started","run_id":format!("{id:08x}"),"peer":hex(&peer)}))
    }

    pub(crate) fn bench_status(&self, id: u32) -> Result<Value> {
        self.bench
            .status(id, false)
            .ok_or(Error::Rpc(RpcFailure::BenchRunNotFound))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn typed_bench_status(&self, id: u32) -> Result<BenchStatus> {
        self.bench
            .typed_status(id)
            .ok_or(Error::Rpc(RpcFailure::BenchRunNotFound))
    }

    /// 仅由已验证 HopAuth 和 E2E 的 DATA Deliver 调用。
    pub(crate) fn bench_deliver(
        &mut self,
        source: NodeId,
        epoch: EpochId,
        ingress: NodeId,
        kind: TransportKind,
        message: BenchMessage,
        now: u64,
    ) -> Result<()> {
        self.check_native()?;
        self.check_member_lease(self.id(), now, true)?;
        self.check_member_lease(source, now, true)?;
        self.check_bench_access(source, now)?;
        if !self.trust.member(&self.id())?.data || !self.trust.member(&source)?.data {
            return Err(Error::Rpc(RpcFailure::DataDenied));
        }
        let incoming = ReplyPath {
            transport: kind,
            next_hop: ingress,
        };
        let mut state = std::mem::take(&mut self.bench);
        let reply = state.on_message(source, epoch, message, incoming, now);
        self.bench = state;
        if let Some(reply) = reply {
            let mut paths = self.bench_paths(source, now);
            paths.sort_by_key(|path| (path.kind != kind || path.next_hop != ingress, path.path));
            let path = paths
                .first()
                .ok_or(Error::Rpc(RpcFailure::BenchNoReturnPath))?;
            self.send_bench_locked(path, &reply, now)?;
        }
        Ok(())
    }

    pub(crate) fn bench_tick(&mut self, now: u64) {
        let mut state = std::mem::take(&mut self.bench);
        state.tick(now, |path, message| {
            self.send_bench_locked(path, message, now)
                .map_err(|error| match error {
                    Error::Invalid(reason) => reason,
                    Error::Transport(reason) => reason.code(),
                    Error::Rpc(failure) => failure.reason(),
                    _ => "BENCH_SEND_FAILED",
                })
        });
        self.bench = state;
    }
}

/// 由一个 Node owner loop 独占；调用方只在认证和授权完成后调用 `on_message`。
#[derive(Default)]
pub(crate) struct State {
    run: Option<Run>,
    receivers: Vec<Receiver>,
    next_reply: u64,
}

impl State {
    pub(crate) fn running(&self) -> bool {
        self.run
            .as_ref()
            .is_some_and(|run| run.current < run.channels.len())
    }

    /// Chunk 阶段仍有负载待发时成立。owner 循环据此在当前 poll 之后立即再让出一次，
    /// 不再按固定间隔等待；其它阶段维持原节奏。
    pub(crate) fn sending(&self) -> bool {
        self.run.as_ref().is_some_and(|run| {
            run.channels
                .get(run.current)
                .is_some_and(|channel| channel.phase == Phase::Chunk)
        })
    }

    /// 调用方产生非零随机标识，并提供互不相同的非零线上 run 标识。
    /// 路径须已按 Managed 的族约束筛选且经 path_transport 验证。
    pub(crate) fn start(
        &mut self,
        id: u32,
        peer: NodeId,
        paths: Vec<(ReadyTransport, u32)>,
        now: u64,
    ) -> std::result::Result<(), RpcFailure> {
        if id == 0 || paths.is_empty() || paths.len() > MAX_CHANNELS {
            return Err(RpcFailure::BenchNoChannel);
        }
        if self
            .run
            .as_ref()
            .is_some_and(|run| run.current < run.channels.len())
        {
            return Err(RpcFailure::BenchBusy);
        }
        for (index, (path, wire_run)) in paths.iter().enumerate() {
            if path.peer != peer
                || *wire_run == 0
                || paths[..index]
                    .iter()
                    .any(|(prior, prior_run)| prior.path == path.path || prior_run == wire_run)
            {
                return Err(RpcFailure::BenchBadChannel);
            }
        }
        let channels = paths
            .into_iter()
            .map(|(path, wire_run)| Channel {
                path,
                wire_run,
                phase: Phase::Ping,
                started: 0,
                next_send: now,
                ping_sent: 0,
                ping_times: BTreeMap::new(),
                rtts: Vec::new(),
                chunks: 0,
                bytes: 0,
                first_block: None,
                last_block: None,
                end_attempts: 0,
                receive: None,
                reply: None,
                reply_varied: false,
                completed: None,
                error: None,
            })
            .collect();
        self.run = Some(Run {
            id,
            peer,
            started: now,
            current: 0,
            channels,
        });
        Ok(())
    }

    /// 单次 tick 最多发送一批 Chunk，发送闭包必须重新核对路径及全部权限。
    ///
    /// 批次上限只限制一次 poll 的工作量：Chunk 阶段之间不再固定等待，由 owner 循环按现有
    /// 维护节奏自然让出；Ping 仍按原间隔，非 Chunk 阶段每次 tick 只发一帧。
    pub(crate) fn tick<F>(&mut self, now: u64, mut send: F)
    where
        F: FnMut(&ReadyTransport, &BenchMessage) -> std::result::Result<(), &'static str>,
    {
        self.receivers.retain(|receiver| now <= receiver.deadline);
        let Some(run) = self.run.as_mut() else { return };
        if now.saturating_sub(run.started) >= RUN_MS {
            for channel in &mut run.channels[run.current..] {
                channel.fail("BENCH_TIMEOUT", Stop::RunTimeout);
            }
            run.current = run.channels.len();
            return;
        }
        let Some(channel) = run.channels.get_mut(run.current) else {
            return;
        };
        if channel.started == 0 {
            channel.started = now.max(1);
        }
        if channel.phase != Phase::Done && now.saturating_sub(channel.started) >= CHANNEL_MS {
            channel.fail("BENCH_TIMEOUT", Stop::ChannelTimeout);
        }
        if channel.phase == Phase::Done {
            run.current += 1;
            return;
        }
        if now < channel.next_send {
            return;
        }
        // 等待 Summary 的阶段不发负载；只在有限次数内重发 End，绝不伪造 Summary。
        if channel.phase == Phase::Wait {
            if channel.receive.is_some() {
                return;
            }
            if channel.end_attempts >= END_ATTEMPTS {
                channel.fail("BENCH_NO_SUMMARY", Stop::NoSummary);
                return;
            }
            channel.next_send = now.saturating_add(SUMMARY_WAIT_MS);
            let message = end_message(channel);
            if let Err(error) = send(&channel.path, &message) {
                channel.fail(error, Stop::SendError);
                return;
            }
            channel.end_attempts += 1;
            return;
        }
        let batch = if channel.phase == Phase::Chunk {
            chunk_batch(channel.chunks)
        } else {
            1
        };
        for _ in 0..batch {
            let phase = channel.phase;
            let chunk_started_at = (phase == Phase::Chunk).then(Instant::now);
            let message = match phase {
                Phase::Ping => BenchMessage::Ping {
                    run: channel.wire_run,
                    seq: channel.ping_sent,
                },
                Phase::Begin => BenchMessage::Begin {
                    run: channel.wire_run,
                    budget_ms: RECEIVE_MS,
                    budget_bytes: MAX_BYTES,
                },
                Phase::Chunk => BenchMessage::Chunk {
                    run: channel.wire_run,
                    seq: channel.chunks,
                    data: vec![0; CHUNK_BYTES],
                },
                Phase::Drain => end_message(channel),
                Phase::Wait | Phase::Done => return,
            };
            let ping_sent_at = (phase == Phase::Ping).then(Instant::now);
            if let Err(error) = send(&channel.path, &message) {
                channel.fail(error, Stop::SendError);
                return;
            }
            match phase {
                Phase::Ping => {
                    channel.ping_times.insert(
                        channel.ping_sent,
                        ping_sent_at.expect("Ping 已记录发送时间"),
                    );
                    channel.ping_sent += 1;
                    channel.next_send = now.saturating_add(PING_INTERVAL_MS);
                    if channel.ping_sent == PINGS {
                        channel.phase = Phase::Begin;
                    }
                }
                Phase::Begin => {
                    channel.phase = Phase::Chunk;
                    channel.next_send = now;
                }
                Phase::Chunk => {
                    channel.chunks += 1;
                    channel.bytes += CHUNK_BYTES as u32;
                    channel.first_block = channel.first_block.or(chunk_started_at);
                    channel.last_block = Some(Instant::now());
                    // 批次之间没有固定等待；下一批由 owner 循环下一次 poll 继续。
                    channel.next_send = now;
                    if channel.chunks == u32::from(MAX_PACKETS) {
                        channel.phase = Phase::Drain;
                        channel.next_send = now.saturating_add(DRAIN_MS);
                    }
                }
                Phase::Drain => {
                    channel.end_attempts = 1;
                    channel.phase = Phase::Wait;
                    channel.next_send = now.saturating_add(SUMMARY_WAIT_MS);
                }
                Phase::Wait | Phase::Done => {}
            }
            if channel.phase != Phase::Chunk {
                break;
            }
        }
    }

    /// 输入必须已经通过 HopAuth、E2E、成员 DATA/管理权限、租约和宿主许可。
    /// 返回值只表示需要回复；调用方仍须选择并核验获准的反向路径。
    pub(crate) fn on_message(
        &mut self,
        peer: NodeId,
        epoch: EpochId,
        message: BenchMessage,
        incoming: ReplyPath,
        now: u64,
    ) -> Option<BenchMessage> {
        self.receivers.retain(|receiver| now <= receiver.deadline);
        match message {
            BenchMessage::Ping { run, seq } => {
                if now < self.next_reply {
                    return None;
                }
                self.next_reply = now.saturating_add(REPLY_INTERVAL_MS);
                Some(BenchMessage::Pong { run, seq })
            }
            BenchMessage::Pong { run, seq } => {
                let channel = self.active_channel(peer, epoch, run)?;
                let sent = channel.ping_times.remove(&seq)?;
                channel.rtts.push(sent.elapsed().as_secs_f64() * 1000.0);
                if channel
                    .reply
                    .as_ref()
                    .is_some_and(|prior| *prior != incoming)
                {
                    channel.reply_varied = true;
                }
                channel.reply.get_or_insert(incoming);
                None
            }
            BenchMessage::Begin {
                run,
                budget_ms,
                budget_bytes,
            } => {
                if budget_ms == 0
                    || budget_ms > RECEIVE_MS
                    || budget_bytes == 0
                    || budget_bytes > MAX_BYTES
                    || self.receivers.len() >= MAX_RECEIVERS
                    || self.receivers.iter().any(|receiver| {
                        receiver.peer == peer && receiver.epoch == epoch && receiver.run == run
                    })
                {
                    return None;
                }
                let receive =
                    Receive::with_budget(run, budget_ms, budget_bytes, MAX_PACKETS).ok()?;
                self.receivers.push(Receiver {
                    peer,
                    epoch,
                    run,
                    deadline: now.saturating_add(u64::from(budget_ms)),
                    receive,
                    first: None,
                    last: None,
                    answers: 0,
                    closed: false,
                });
                None
            }
            BenchMessage::Chunk { run, seq, data } => {
                let receiver = self.receivers.iter_mut().find(|receiver| {
                    receiver.peer == peer && receiver.epoch == epoch && receiver.run == run
                })?;
                // 收到 End 之后窗口已经关闭；排空期之外的迟到 Chunk 不再计入。
                if receiver.closed {
                    return None;
                }
                if receiver.receive.observe(seq, data.len()).ok()? {
                    let arrived = Instant::now();
                    receiver.first.get_or_insert(arrived);
                    receiver.last = Some(arrived);
                }
                None
            }
            BenchMessage::End { run, .. } => {
                if now < self.next_reply {
                    return None;
                }
                let index = self.receivers.iter().position(|receiver| {
                    receiver.peer == peer && receiver.epoch == epoch && receiver.run == run
                })?;
                let reply = {
                    let receiver = &mut self.receivers[index];
                    if receiver.answers >= SUMMARY_ANSWERS {
                        return None;
                    }
                    receiver.closed = true;
                    receiver.answers += 1;
                    // 保留记录供有限次重摘要：UDP 丢一个 Summary 时不必重跑整轮。
                    receiver.deadline =
                        receiver.deadline.max(now.saturating_add(SUMMARY_RETAIN_MS));
                    receiver.receive.summary(receiver.window_ms()).ok()?
                };
                self.next_reply = now.saturating_add(REPLY_INTERVAL_MS);
                Some(reply)
            }
            BenchMessage::Summary {
                run,
                received_bytes,
                received_packets,
                elapsed_ms,
            } => {
                let channel = self.active_channel(peer, epoch, run)?;
                if channel.phase != Phase::Wait
                    || received_bytes > channel.bytes
                    || u32::from(received_packets) > channel.chunks
                    || elapsed_ms > RECEIVE_MS
                {
                    return None;
                }
                channel.receive = Some((received_bytes, received_packets, elapsed_ms));
                if channel
                    .reply
                    .as_ref()
                    .is_some_and(|prior| *prior != incoming)
                {
                    channel.reply_varied = true;
                }
                channel.reply.get_or_insert(incoming);
                // 收端窗口不足一毫秒时它只能报 0：保留不完整状态，不给速率。
                if channel.rtts.is_empty() || elapsed_ms == 0 {
                    channel.fail("BENCH_INCOMPLETE", Stop::Summary);
                } else {
                    channel.complete(Stop::Summary);
                }
                None
            }
        }
    }

    fn active_channel(
        &mut self,
        peer: NodeId,
        epoch: EpochId,
        wire_run: u32,
    ) -> Option<&mut Channel> {
        let run = self.run.as_mut()?;
        if run.peer != peer {
            return None;
        }
        let channel = run.channels.get_mut(run.current)?;
        if channel.path.epoch != epoch
            || channel.wire_run != wire_run
            || channel.phase == Phase::Done
        {
            return None;
        }
        Some(channel)
    }

    pub(crate) fn status(&self, id: u32, typed: bool) -> Option<Value> {
        let run = self.run.as_ref().filter(|run| run.id == id)?;
        let channels: Vec<Value> = run.channels.iter().map(|channel| {
            let mut value = json!({"path":hex(&channel.path.path),"transport":channel.path.kind.name(),
                "next_hop":hex(&channel.path.next_hop),
                "route":if channel.path.next_hop == run.peer { "direct" } else { "relay" },
                "status":match channel.phase {
                    Phase::Done if channel.error.is_none() => "ok",
                    Phase::Done => "failed",
                    _ if typed => "running",
                    _ => "failed",
                }});
            if let Some(error) = channel.error { value["error"] = json!(error); }
            if channel.phase == Phase::Done && let Some(completed) = channel.completed {
                value["completed"] = json!(completed.code());
            }
            // 实际交给发送路径的负载；窗口不足一毫秒时不给 window_ms，也不推算速率。
            let mut sent = json!({"bytes":channel.bytes,"chunks":channel.chunks});
            if let Some(window) = channel.send_window_ms() { sent["window_ms"] = json!(window); }
            value["sent"] = sent;
            if !channel.rtts.is_empty() {
                let mut samples = channel.rtts.clone();
                samples.sort_by(f64::total_cmp);
                let percentile = |n: usize| samples[(samples.len() * n).div_ceil(100).saturating_sub(1)];
                value["rtt_ms"] = json!({"p50":percentile(50),"p95":percentile(95),"sent":channel.ping_sent,"received":samples.len()});
            }
            if let Some((bytes, packets, elapsed)) = channel.receive {
                // 差额同时包含真丢包和收端窗口关闭后才到、因此没计入的 Chunk。
                value["lost_chunks"] = json!(channel.chunks.saturating_sub(u32::from(packets)));
                if elapsed > 0 {
                    value["receive"] = json!({"bytes":bytes,"packets":packets,"elapsed_ms":elapsed,"mbps":f64::from(bytes) * 8.0 / (f64::from(elapsed) * 1000.0)});
                }
            }
            if let Some(window) = channel.send_window().filter(|window| window.as_millis() > 0) {
                value["offered_mbps"] = json!(f64::from(channel.bytes) * 8.0 / (window.as_secs_f64() * 1_000_000.0));
            }
            if let Some(reply) = &channel.reply
                && (channel.reply_varied || reply.next_hop != channel.path.next_hop || reply.transport != channel.path.kind)
            {
                value["reply"] = json!({"transport":reply.transport.name(),"next_hop":hex(&reply.next_hop),"varied":channel.reply_varied});
            }
            value
        }).collect();
        if typed {
            let state = if run.current != run.channels.len() {
                "running"
            } else if run.channels.iter().all(|channel| channel.error.is_some()) {
                "failed"
            } else {
                "completed"
            };
            return Some(
                json!({"run_id":format!("{:08x}",run.id),"state":state,"measurements":channels}),
            );
        }
        Some(
            json!({"event":"bench_status","run_id":format!("{:08x}",run.id),"peer":hex(&run.peer),"done":run.current == run.channels.len(),"channels":channels}),
        )
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn typed_status(&self, id: u32) -> Option<BenchStatus> {
        let run = self.run.as_ref().filter(|run| run.id == id)?;
        let state = if run.current != run.channels.len() {
            BenchRunState::Running
        } else if run.channels.iter().all(|channel| channel.error.is_some()) {
            BenchRunState::Failed
        } else {
            BenchRunState::Completed
        };
        Some(BenchStatus {
            run_id: run.id.to_be_bytes(),
            state,
            measurements: run
                .channels
                .iter()
                .map(|channel| measurement_record(run.peer, channel))
                .collect(),
        })
    }
}

#[cfg(target_os = "linux")]
fn measurement_record(peer: NodeId, channel: &Channel) -> BenchMeasurement {
    let status = match channel.phase {
        Phase::Done if channel.error.is_none() => BenchMeasurementStatus::Ok,
        Phase::Done => BenchMeasurementStatus::Failed,
        _ => BenchMeasurementStatus::Running,
    };
    let rtt_ms = (!channel.rtts.is_empty()).then(|| {
        let mut samples = channel.rtts.clone();
        samples.sort_by(f64::total_cmp);
        let percentile = |n: usize| samples[(samples.len() * n).div_ceil(100).saturating_sub(1)];
        BenchRtt {
            p50: percentile(50),
            p95: percentile(95),
            sent: channel.ping_sent,
            received: samples.len(),
        }
    });
    let (lost_chunks, receive) = match channel.receive {
        Some((bytes, packets, elapsed)) => (
            Some(channel.chunks.saturating_sub(u32::from(packets))),
            (elapsed > 0).then(|| BenchReceive {
                bytes,
                packets,
                elapsed_ms: elapsed,
                mbps: f64::from(bytes) * 8.0 / (f64::from(elapsed) * 1000.0),
            }),
        ),
        None => (None, None),
    };
    let offered_mbps = channel
        .send_window()
        .filter(|window| window.as_millis() > 0)
        .map(|window| f64::from(channel.bytes) * 8.0 / (window.as_secs_f64() * 1_000_000.0));
    let reply = channel
        .reply
        .as_ref()
        .filter(|reply| {
            channel.reply_varied
                || reply.next_hop != channel.path.next_hop
                || reply.transport != channel.path.kind
        })
        .map(|reply| BenchReply {
            transport: reply.transport,
            next_hop: reply.next_hop,
            varied: channel.reply_varied,
        });
    BenchMeasurement {
        path: channel.path.path,
        transport: channel.path.kind,
        next_hop: channel.path.next_hop,
        route: if channel.path.next_hop == peer {
            BenchRoute::Direct
        } else {
            BenchRoute::Relay
        },
        status,
        error: channel.error.map(str::to_owned),
        completed: (channel.phase == Phase::Done)
            .then(|| channel.completed.map(|stop| stop.code().to_owned()))
            .flatten(),
        sent: BenchSent {
            bytes: channel.bytes,
            chunks: channel.chunks,
            window_ms: channel.send_window_ms(),
        },
        rtt_ms,
        lost_chunks,
        receive,
        offered_mbps,
        reply,
    }
}
