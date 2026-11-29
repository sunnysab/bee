//! 成员测速的有界状态；发送、身份验证和路径权限由 Node 调用方执行。
use crate::{IngressMode, Node, ReadyTransport, TransportKind};
use mesh_core::{EpochId, Error, NodeId, Result};
use mesh_wire::bench::{BenchMessage, MAX_CHUNK, Receive};
use serde_json::{Value, json};
use std::{collections::BTreeMap, time::Instant};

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
const SEND_INTERVAL_MS: u64 = 10;
const SEND_BATCH: usize = 8;
const PING_INTERVAL_MS: u64 = 40;
const PINGS: u32 = 8;
const REPLY_INTERVAL_MS: u64 = 20;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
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
        if self.management_view.is_some() {
            return Err(Error::Invalid("BENCH_MANAGED_IP_POLICY_REQUIRED"));
        }
        self.check_management_access(expected.peer, true, Some(now))?;
        let actual = self.path_transport(expected.path, expected.remote_addr.is_ipv6(), now)?;
        if !same_transport(expected, &actual) {
            return Err(Error::Invalid("BENCH_PATH_CHANGED"));
        }
        let route = self.paths.route(expected.path, now / 1000)?;
        let IngressMode::HopAuth { epoch } = route.mode else {
            return Err(Error::Invalid("HOP_AUTH_REQUIRED"));
        };
        let budget = route.frame_budget;
        let address = self.endpoint(route.next, now, Some(expected.remote_addr.is_ipv6()))?;
        let endpoint = self.udp_endpoint(route.next, address)?;
        if endpoint.socket != expected.socket {
            return Err(Error::Invalid("BENCH_PATH_CHANGED"));
        }
        let budget = usize::from(budget).min(self.egress_budget(route.next, endpoint)?);
        let mut frame = self
            .sessions
            .get(&(route.peer, route.epoch))
            .ok_or(Error::Invalid("SESSION_NOT_FOUND"))?
            .encrypt_bench(message, route.label, 16, now / 1000)?;
        let key = self
            .hop_keys
            .get(&(route.next, epoch))
            .ok_or(Error::Invalid("HOP_KEY_NOT_FOUND"))?;
        let tag = key.send.tag(expected.path, route.generation, &frame)?;
        frame.extend(tag);
        if frame.len() > budget {
            return Err(Error::Invalid("PATH_MTU_EXCEEDED"));
        }
        self.transmit_on(route.next, endpoint, &frame, now, Some(expected.path))?;
        self.stats.sent_data += 1;
        Ok(())
    }
}

/// 本端观察到的回程入站末跳和外层传输，不代表对端首跳。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReplyPath {
    pub transport: &'static str,
    pub next_hop: NodeId,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Ping,
    Begin,
    Chunk,
    End,
    Wait,
    Done,
}

struct Channel {
    path: ReadyTransport,
    transport: &'static str,
    wire_run: u32,
    phase: Phase,
    started: u64,
    next_send: u64,
    ping_sent: u32,
    ping_times: BTreeMap<u32, Instant>,
    rtts: Vec<f64>,
    chunks: u32,
    bytes: u32,
    receive: Option<(u32, u16, u16)>,
    reply: Option<ReplyPath>,
    reply_varied: bool,
    load_started: Option<u64>,
    load_finished: Option<u64>,
    error: Option<&'static str>,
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
    start: u64,
    deadline: u64,
    receive: Receive,
}

fn transport_name(kind: TransportKind) -> &'static str {
    match kind {
        TransportKind::Udp4 => "udp4",
        TransportKind::Udp6 => "udp6",
        TransportKind::Tcp4 => "tcp4",
        TransportKind::Tcp6 => "tcp6",
    }
}

impl Node {
    pub(crate) fn bench_start(
        &mut self,
        peer: NodeId,
        requested: Option<&str>,
        now: u64,
    ) -> Result<Value> {
        if peer == self.id()
            || !self.trust.member(&peer)?.data
            || !self.trust.member(&self.id())?.data
        {
            return Err(Error::Invalid("DATA_DENIED"));
        }
        self.check_native()?;
        self.check_member_lease(self.id(), now, true)?;
        self.check_member_lease(peer, now, true)?;
        self.check_management_access(peer, true, Some(now))?;
        if self.management_view.is_some() {
            return Err(Error::Invalid("BENCH_MANAGED_IP_POLICY_REQUIRED"));
        }
        if requested.is_some_and(|kind| !matches!(kind, "udp4" | "udp6" | "tcp4" | "tcp6")) {
            return Err(Error::Invalid("BENCH_BAD_CHANNEL"));
        }
        let mut paths = self.bench_paths(peer, now);
        paths.sort_by_key(|path| {
            let rank = match path.kind {
                TransportKind::Udp4 => 0,
                TransportKind::Udp6 => 1,
                TransportKind::Tcp4 => 2,
                TransportKind::Tcp6 => 3,
            };
            (rank, path.path)
        });
        if let Some(kind) = requested {
            paths.retain(|path| transport_name(path.kind) == kind);
        }
        if paths.is_empty() {
            return Err(Error::Invalid(if requested.is_some() {
                "BENCH_CHANNEL_UNAVAILABLE"
            } else {
                "BENCH_NO_READY_PATH"
            }));
        }
        if paths.iter().any(|path| {
            !self
                .sessions
                .get(&(peer, path.epoch))
                .is_some_and(|session| session.bench_enabled())
        }) {
            return Err(Error::Invalid("BENCH_UNSUPPORTED"));
        }
        paths.truncate(MAX_CHANNELS);
        let id = u32::from_be_bytes(mesh_core::random::<4>()?);
        let mut selected = Vec::with_capacity(paths.len());
        for path in paths {
            let wire_run = u32::from_be_bytes(mesh_core::random::<4>()?);
            selected.push((path, transport_name(path.kind), wire_run));
        }
        self.bench
            .start(id, peer, selected, now)
            .map_err(Error::Invalid)?;
        Ok(json!({"event":"bench_started","run_id":format!("{id:08x}"),"peer":hex(&peer)}))
    }

    pub(crate) fn bench_status(&self, id: u32) -> Result<Value> {
        self.bench
            .status(id)
            .ok_or(Error::Invalid("BENCH_RUN_NOT_FOUND"))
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
        self.check_management_access(source, false, Some(now))?;
        if self.management_view.is_some() {
            return Err(Error::Invalid("BENCH_MANAGED_IP_POLICY_REQUIRED"));
        }
        if !self.trust.member(&self.id())?.data || !self.trust.member(&source)?.data {
            return Err(Error::Invalid("DATA_DENIED"));
        }
        let incoming = ReplyPath {
            transport: transport_name(kind),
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
                .ok_or(Error::Invalid("BENCH_NO_RETURN_PATH"))?;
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

    /// 调用方产生非零随机标识，并提供互不相同的非零线上 run 标识。
    /// 路径须已按 Managed 的族约束筛选且经 path_transport 验证。
    pub(crate) fn start(
        &mut self,
        id: u32,
        peer: NodeId,
        paths: Vec<(ReadyTransport, &'static str, u32)>,
        now: u64,
    ) -> std::result::Result<(), &'static str> {
        if id == 0 || paths.is_empty() || paths.len() > MAX_CHANNELS {
            return Err("BENCH_NO_CHANNEL");
        }
        if self
            .run
            .as_ref()
            .is_some_and(|run| run.current < run.channels.len())
        {
            return Err("BENCH_BUSY");
        }
        for (index, (path, transport, wire_run)) in paths.iter().enumerate() {
            if path.peer != peer
                || *wire_run == 0
                || !matches!(
                    (path.kind, *transport),
                    (TransportKind::Udp4, "udp4")
                        | (TransportKind::Udp6, "udp6")
                        | (TransportKind::Tcp4, "tcp4")
                        | (TransportKind::Tcp6, "tcp6")
                )
                || paths[..index]
                    .iter()
                    .any(|(prior, _, prior_run)| prior.path == path.path || prior_run == wire_run)
            {
                return Err("BENCH_BAD_CHANNEL");
            }
        }
        let channels = paths
            .into_iter()
            .map(|(path, transport, wire_run)| Channel {
                path,
                transport,
                wire_run,
                phase: Phase::Ping,
                started: 0,
                next_send: now,
                ping_sent: 0,
                ping_times: BTreeMap::new(),
                rtts: Vec::new(),
                chunks: 0,
                bytes: 0,
                receive: None,
                reply: None,
                reply_varied: false,
                load_started: None,
                load_finished: None,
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

    /// 单次最多发送八帧，发送闭包必须重新核对路径及全部权限。
    pub(crate) fn tick<F>(&mut self, now: u64, mut send: F)
    where
        F: FnMut(&ReadyTransport, &BenchMessage) -> std::result::Result<(), &'static str>,
    {
        self.receivers.retain(|receiver| now <= receiver.deadline);
        let Some(run) = self.run.as_mut() else { return };
        if now.saturating_sub(run.started) >= RUN_MS {
            for channel in &mut run.channels[run.current..] {
                channel.error.get_or_insert("BENCH_TIMEOUT");
                channel.phase = Phase::Done;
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
        if now.saturating_sub(channel.started) >= CHANNEL_MS {
            channel.error.get_or_insert("BENCH_TIMEOUT");
            channel.phase = Phase::Done;
        }
        if channel.phase == Phase::Done {
            run.current += 1;
            return;
        }
        if now < channel.next_send || channel.phase == Phase::Wait {
            return;
        }
        for batch_index in 0..SEND_BATCH {
            let phase = channel.phase;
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
                Phase::End => BenchMessage::End {
                    run: channel.wire_run,
                    sent_bytes: channel.bytes,
                    elapsed_ms: now.saturating_sub(channel.started).min(u64::from(u32::MAX)) as u32,
                },
                Phase::Wait | Phase::Done => return,
            };
            let ping_sent_at = (phase == Phase::Ping).then(Instant::now);
            if let Err(error) = send(&channel.path, &message) {
                channel.error = Some(error);
                channel.phase = Phase::Done;
                return;
            }
            match phase {
                Phase::Ping => {
                    channel.ping_times.insert(
                        channel.ping_sent,
                        ping_sent_at.expect("Ping 已记录发送时间"),
                    );
                    channel.ping_sent += 1;
                    if channel.ping_sent == PINGS {
                        channel.phase = Phase::Begin;
                    }
                }
                Phase::Begin => {
                    channel.load_started = Some(now);
                    channel.phase = Phase::Chunk;
                }
                Phase::Chunk => {
                    channel.chunks += 1;
                    channel.bytes += CHUNK_BYTES as u32;
                    if channel.chunks == u32::from(MAX_PACKETS) {
                        channel.load_finished = Some(now);
                        channel.phase = Phase::End;
                    }
                }
                Phase::End => channel.phase = Phase::Wait,
                Phase::Wait | Phase::Done => {}
            }
            if phase != Phase::Chunk
                || channel.phase != Phase::Chunk
                || batch_index + 1 == SEND_BATCH
            {
                channel.next_send = now.saturating_add(if phase == Phase::Ping {
                    PING_INTERVAL_MS
                } else {
                    SEND_INTERVAL_MS
                });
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
                    start: now,
                    deadline: now.saturating_add(u64::from(budget_ms)),
                    receive,
                });
                None
            }
            BenchMessage::Chunk { run, seq, data } => {
                let receiver = self.receivers.iter_mut().find(|receiver| {
                    receiver.peer == peer && receiver.epoch == epoch && receiver.run == run
                })?;
                receiver.receive.observe(seq, data.len()).ok()?;
                None
            }
            BenchMessage::End { run, .. } => {
                if now < self.next_reply {
                    return None;
                }
                let index = self.receivers.iter().position(|receiver| {
                    receiver.peer == peer && receiver.epoch == epoch && receiver.run == run
                })?;
                let receiver = self.receivers.remove(index);
                self.next_reply = now.saturating_add(REPLY_INTERVAL_MS);
                let elapsed = now
                    .saturating_sub(receiver.start)
                    .min(u64::from(RECEIVE_MS)) as u16;
                receiver.receive.summary(elapsed).ok()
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
                if channel.rtts.is_empty() || elapsed_ms == 0 {
                    channel.error = Some("BENCH_INCOMPLETE");
                }
                channel.phase = Phase::Done;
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

    pub(crate) fn status(&self, id: u32) -> Option<Value> {
        let run = self.run.as_ref().filter(|run| run.id == id)?;
        let channels: Vec<Value> = run.channels.iter().map(|channel| {
            let mut value = json!({"path":hex(&channel.path.path),"transport":channel.transport,
                "next_hop":hex(&channel.path.next_hop),
                "route":if channel.path.next_hop == run.peer { "direct" } else { "relay" },
                "status":if channel.phase == Phase::Done && channel.error.is_none() { "ok" } else { "failed" }});
            if let Some(error) = channel.error { value["error"] = json!(error); }
            if !channel.rtts.is_empty() {
                let mut samples = channel.rtts.clone();
                samples.sort_by(f64::total_cmp);
                let percentile = |n: usize| samples[(samples.len() * n).div_ceil(100).saturating_sub(1)];
                value["rtt_ms"] = json!({"p50":percentile(50),"p95":percentile(95),"sent":channel.ping_sent,"received":samples.len()});
            }
            if let Some((bytes, packets, elapsed)) = channel.receive.filter(|(_, _, elapsed)| *elapsed > 0) {
                value["receive"] = json!({"bytes":bytes,"packets":packets,"elapsed_ms":elapsed,"mbps":f64::from(bytes) * 8.0 / (f64::from(elapsed) * 1000.0)});
            }
            if let (Some(start), Some(end)) = (channel.load_started, channel.load_finished)
                && end > start
            {
                value["offered_mbps"] = json!(f64::from(channel.bytes) * 8.0 / ((end - start) as f64 * 1000.0));
            }
            if let Some(reply) = &channel.reply
                && (channel.reply_varied || reply.next_hop != channel.path.next_hop || reply.transport != channel.transport)
            {
                value["reply"] = json!({"transport":reply.transport,"next_hop":hex(&reply.next_hop),"varied":channel.reply_varied});
            }
            value
        }).collect();
        Some(
            json!({"event":"bench_status","run_id":format!("{:08x}",run.id),"peer":hex(&run.peer),"done":run.current == run.channels.len(),"channels":channels}),
        )
    }
}
