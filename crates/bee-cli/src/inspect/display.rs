//! 成员状态和统计的终端展示，只消费已经取得的快照。
use super::{PeerView, SCHEMA, Snapshot, StatusView, TRANSPORTS, flag, invalid, number, text};
use crate::dataplane::{Backend, dataplane};
use bee::PlatformStatus;
use bee_core::Result;
use serde_json::Value;
use std::{io::Write, path::Path};

impl StatusView<'_> {
    fn capability(&self) -> &'static str {
        match (self.native, self.native_closed) {
            (false, _) => "未提供",
            (true, true) => "关闭",
            (true, false) => "开启",
        }
    }

    /// 文本视图里的一行：策略名与它所隐含的 allowlist 事实分开写。
    fn policy_line(&self) -> &'static str {
        match self.policy {
            "direct" => "direct（无主机白名单，仅限单播）",
            "file" => "file（按主机和端点白名单）",
            _ => "未知",
        }
    }
}

fn count(value: &Value, key: &str) -> String {
    sample(value.get(key).and_then(Value::as_u64))
}

/// 没有样本时写未知；不拿 0 冒充 RTT 或丢包率。
fn sample(value: Option<u64>) -> String {
    value.map_or_else(|| "未知".to_string(), |value| value.to_string())
}

fn write_mtu_probe(out: &mut impl Write, mtu: &Value) -> Result<()> {
    writeln!(
        out,
        " 已确认={} 观测上限={} 探测={} 失败次数={} 有效期(ms)={} 事件={}",
        sample(mtu["confirmed_frame_bytes"].as_u64()),
        sample(mtu["observed_cap_bytes"].as_u64()),
        sample(mtu["probe_size_bytes"].as_u64()),
        sample(mtu["probe_count"].as_u64()),
        sample(mtu["valid_for_ms"].as_u64()),
        mtu["last_event"].as_str().unwrap_or("未知"),
    )?;
    Ok(())
}

fn short_node(node: &str) -> String {
    if node.len() == 64 && node.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        format!("{}…{}", &node[..8], &node[56..])
    } else {
        node.escape_debug().to_string()
    }
}

fn yes_no(value: bool) -> &'static str {
    if value { "是" } else { "否" }
}

/// 过期时间：有 daemon 的单调毫秒就写相对秒，否则照实写绝对刻度。
fn expiry(expires_at_ms: u64, monotonic: Option<u64>) -> String {
    let Some(now) = monotonic else {
        return format!("过期时刻 {expires_at_ms} ms（单调时钟）");
    };
    let remaining = i128::from(expires_at_ms) - i128::from(now);
    let seconds = remaining / 1000;
    if remaining >= 0 {
        format!("{seconds} 秒后过期")
    } else {
        format!("已过期 {} 秒", -seconds)
    }
}

fn show_connectivity(status: &Value, out: &mut impl Write) -> Result<()> {
    let Some(connectivity) = status.get("connectivity").filter(|v| v.is_object()) else {
        return Ok(());
    };
    writeln!(out, "  连通性")?;
    let dht = &connectivity["dht"];
    if let Some(enabled) = dht["enabled"].as_bool() {
        let state = if dht["feature_available"].as_bool() == Some(false) {
            "不可用"
        } else if enabled {
            "已启用"
        } else {
            "已禁用"
        };
        write!(out, "    DHT  {state}")?;
        if enabled {
            if let Some(hints) = dht["hints_count"].as_u64() {
                write!(out, " 候选={hints}")?;
            }
            if let Some(error) = dht["last_error"].as_str() {
                write!(out, " 查询错误={error}")?;
            }
            if dht["announce_enabled"].as_bool() == Some(true) {
                write!(out, " 公告=已启用")?;
            }
            if let Some(error) = dht["last_announce_error"].as_str() {
                write!(out, " 公告错误={error}")?;
            }
        }
        writeln!(out)?;
    }
    if let Some(mapping) = connectivity.get("mapping") {
        match (mapping["local"].as_str(), mapping["external"].as_str()) {
            (Some(local), Some(external)) => {
                writeln!(out, "    端口映射  {local} -> {external}（网关报告）")?;
            }
            _ => writeln!(out, "    端口映射  暂无有效观测")?,
        }
    }
    if let Some(stun) = connectivity["stun"].as_array() {
        let mut endpoints = std::collections::BTreeSet::new();
        for entry in stun {
            if let (Some(socket), Some(external)) =
                (entry["socket"].as_u64(), entry["external"].as_str())
            {
                endpoints.insert((socket, external));
            }
        }
        if endpoints.is_empty() {
            writeln!(out, "    STUN  暂无有效观测")?;
        } else {
            for (socket, endpoint) in endpoints {
                writeln!(out, "    STUN  套接字={socket} 外部地址={endpoint}")?;
            }
        }
    }
    if let Some(punch) = connectivity["punch"].as_array() {
        let proved = punch
            .iter()
            .filter(|round| {
                round["candidates"].as_array().is_some_and(|candidates| {
                    candidates
                        .iter()
                        .any(|candidate| candidate["proved"].as_bool() == Some(true))
                })
            })
            .count();
        writeln!(out, "    打洞  轮数={} 已验证轮数={proved}", punch.len())?;
    }
    Ok(())
}

fn show_dataplane(platform: &PlatformStatus, out: &mut impl Write) -> Result<()> {
    let Some(view) = dataplane(platform) else {
        if platform.kernel_endpoint.is_some() || platform.kernel_relay.is_some() {
            writeln!(out, "  数据面  未知")?;
        }
        return Ok(());
    };
    let role = match view.role {
        "endpoint" => "端点",
        "relay" => "中继",
        _ => "成员",
    };
    write!(out, "  数据面  角色={role}")?;
    if let Some(requested) = view.requested {
        let requested = match requested {
            "auto" => "自动",
            "kernel" => "内核",
            "userspace" => "用户态",
            other => other,
        };
        write!(out, " 偏好={requested}")?;
    }
    match view.backend {
        Backend::Userspace => writeln!(out, " 后端=用户态")?,
        Backend::Fallback(code) => writeln!(out, " 后端=用户态 回退原因={code}")?,
        Backend::Pending => writeln!(out, " 后端=内核 绑定=未确认")?,
        Backend::Unavailable(error) => writeln!(out, " 后端=内核 绑定=未知 错误={error}")?,
        Backend::Endpoint(n) => writeln!(out, " 后端=内核 绑定=已生效 有效端点={n}")?,
        Backend::Relay => writeln!(out, " 后端=内核 绑定=已生效")?,
    }
    Ok(())
}

fn show_summary(view: &StatusView, out: &mut impl Write) -> Result<()> {
    let direct = view.direct_paths();
    writeln!(out, "  成员数  {}", view.members)?;
    writeln!(
        out,
        "  已报告路径  {} 条（直连 {direct}，经其他成员 {}）",
        view.paths.len(),
        view.paths.len() - direct,
    )?;
    // status 最多报告 64 条路径；被截断时明说，免得读成只有这些。
    if view.paths_total > view.paths.len() as u64 {
        writeln!(
            out,
            "  路径明细  仅显示 {} 条，共 {} 条",
            view.paths.len(),
            view.paths_total
        )?;
    }
    writeln!(out, "  原生传输  {}", view.capability())?;
    writeln!(out, "  传输策略  {}", view.policy_line())?;
    Ok(())
}

pub(super) fn show(
    socket: &Path,
    monotonic: Option<u64>,
    status: &Value,
    view: &StatusView,
    out: &mut impl Write,
) -> Result<()> {
    const BAD: &str = "SHOW_BAD_STATUS";
    writeln!(out, "Bee 成员状态")?;
    writeln!(out, "  控制入口  {}", socket.display())?;
    show_summary(view, out)?;
    match view.governance_dns {
        Some(dns) => match dns["domain"].as_str() {
            Some(domain) => writeln!(out, "  治理 DNS 域  {}", domain.escape_debug())?,
            None => writeln!(out, "  治理 DNS 域  未声明")?,
        },
        None => writeln!(out, "  治理 DNS 名与域  不可用")?,
    }
    show_dataplane(&view.platform, out)?;
    if let Some(enabled) = view
        .multicast
        .and_then(|status| status.get("enabled"))
        .and_then(Value::as_bool)
    {
        writeln!(out, "  组播  {}", if enabled { "已启用" } else { "未启用" })?;
    }
    writeln!(
        out,
        "  网桥  读取={} 写入={} 丢弃={} 已发送={} 排队={}",
        count(view.bridge, "reads"),
        count(view.bridge, "writes"),
        count(view.bridge, "dropped"),
        count(view.bridge, "sent"),
        count(view.bridge, "queued_packets"),
    )?;
    writeln!(
        out,
        "  组网转发  发送数据={} 已交付={} 丢弃={}",
        count(view.mesh, "sent_data"),
        count(view.mesh, "delivered"),
        count(view.mesh, "dropped"),
    )?;
    if view.mesh.get("reassembly_expired").is_some() {
        writeln!(
            out,
            "  分片重组  过期={} 淘汰={}",
            number(view.mesh, "reassembly_expired", BAD)?,
            number(view.mesh, "reassembly_evicted", BAD)?,
        )?;
    }
    for (name, title) in [("path_wait", "路径等待"), ("aggregate_queue", "聚合队列")] {
        let Some(queue) = view.bridge.get(name) else {
            continue;
        };
        let sent = number(queue, "sent", BAD)?;
        let total = number(queue, "total_wait_ms", BAD)?;
        write!(
            out,
            "  {title}  等待={} 已发送={sent} 平均等待(ms)={} 最长等待(ms)={} 队列满={} 失效={} 发送失败={}",
            number(queue, "pending", BAD)?,
            sample(total.checked_div(sent)),
            number(queue, "max_wait_ms", BAD)?,
            number(queue, "full", BAD)?,
            number(queue, "invalidated", BAD)?,
            number(queue, "send_failed", BAD)?,
        )?;
        if name == "path_wait" {
            write!(
                out,
                " 过期={}",
                number(view.bridge, "path_wait_expired", BAD)?
            )?;
        }
        writeln!(out)?;
    }
    if let Some(frames_too_small) = view.mesh["drop_reasons"]["MTU_TOO_SMALL"]
        .as_u64()
        .filter(|n| *n > 0)
    {
        writeln!(out, "  MTU  帧空间不足={frames_too_small}")?;
    }
    show_connectivity(status, out)?;
    show_peering(status, out)?;
    for peer in &view.peers {
        show_peer(peer, view, monotonic, out)?;
    }
    Ok(())
}

fn show_peering(status: &Value, out: &mut impl Write) -> Result<()> {
    const BAD: &str = "SHOW_BAD_STATUS";
    if let Some(mappings) = status["peering"]["mappings"].as_array() {
        for mapping in mappings {
            let context = text(mapping, "context", BAD)?;
            let gateway = text(mapping, "local_gateway", BAD)?;
            let role = match text(mapping, "role", BAD)? {
                "gateway" => "网关",
                "member" => "成员",
                other => other,
            };
            let handshake = match text(mapping, "handshake", BAD)? {
                "handshaking" => "握手中",
                "established" => "已建立",
                "idle" => "空闲",
                other => other,
            };
            writeln!(
                out,
                "  跨网连接  {context} 角色={role} 网关={gateway} 握手={handshake}"
            )?;
            if let Some(keepalive) = mapping.get("keepalive") {
                writeln!(
                    out,
                    "    跨网保活  间隔(ms)={} 等待={} 已降级={} 本地MTU受限={} 远端MTU受限={}",
                    number(keepalive, "interval_ms", BAD)?,
                    number(keepalive, "pending", BAD)?,
                    yes_no(flag(keepalive, "deprioritized", BAD)?),
                    yes_no(flag(keepalive, "local_mtu_blocked", BAD)?),
                    yes_no(flag(keepalive, "remote_mtu_blocked", BAD)?)
                )?;
            }
            if let Some(dns) = mapping.get("dns") {
                let state = text(dns, "state", BAD)?;
                write!(out, "    跨网 DNS  状态={state}")?;
                if state == "ready" {
                    write!(out, " 候选={}", number(dns, "candidates", BAD)?)?;
                }
                writeln!(out)?;
            }
            if let Some(declaration) = mapping.get("declaration") {
                let auto = flag(declaration, "auto_renew", BAD)?;
                write!(
                    out,
                    "    跨网声明  阶段={} 自动续期={} 本地过期时间={} 远端过期时间={}",
                    text(declaration, "phase", BAD)?,
                    yes_no(auto),
                    number(declaration, "local_expires", BAD)?,
                    number(declaration, "remote_expires", BAD)?,
                )?;
                if auto {
                    write!(
                        out,
                        " 本地声明过期时间={}",
                        number(declaration, "local_declaration_expires", BAD)?
                    )?;
                }
                writeln!(out)?;
            }
            if let Some(transit) = mapping.get("transit") {
                writeln!(
                    out,
                    "    跨网过境  已配置={} 最早过期时间={} 过期={} 已撤回={} 根已撤销={} 待确认={}",
                    number(transit, "configured", BAD)?,
                    number(transit, "earliest_expires", BAD)?,
                    number(transit, "expired", BAD)?,
                    number(transit, "withdrawn", BAD)?,
                    number(transit, "root_revoked", BAD)?,
                    number(transit, "pending_ack", BAD)?,
                )?;
            }
            if let Some(control) = mapping.get("control") {
                writeln!(
                    out,
                    "    跨网控制  已建立会话={} 连续换钥={} 已发保活={} 已确认保活={}",
                    number(control, "sessions_established", BAD)?,
                    number(control, "continuous_rekeys", BAD)?,
                    number(control, "keepalive_sent", BAD)?,
                    number(control, "keepalive_acked", BAD)?,
                )?;
            }
            if let Some(traffic) = mapping.get("traffic").filter(|value| !value.is_null()) {
                writeln!(
                    out,
                    "    跨网 DATA  发送帧={} 发送字节={} 接收帧={} 接收字节={}",
                    number(traffic, "tx_frames", BAD)?,
                    number(traffic, "tx_bytes", BAD)?,
                    number(traffic, "rx_frames", BAD)?,
                    number(traffic, "rx_bytes", BAD)?,
                )?;
                if traffic.get("tx_packets").is_some() {
                    writeln!(
                        out,
                        "    跨网 IP  发送包={} 分片发送={} 接收包={} 重组接收={}",
                        number(traffic, "tx_packets", BAD)?,
                        number(traffic, "tx_fragmented_packets", BAD)?,
                        number(traffic, "rx_packets", BAD)?,
                        number(traffic, "rx_reassembled_packets", BAD)?,
                    )?;
                }
            }
            if let Some(mtu) = mapping.get("pmtu").filter(|value| value.is_object()) {
                write!(
                    out,
                    "    跨网 PMTU  {} 套接字={} 状态={} 帧预算={} 本地上限={} 对端上限={}",
                    text(mtu, "family", BAD)?,
                    sample(mtu["socket"].as_u64()),
                    text(mtu, "state", BAD)?,
                    mtu["frame_budget"]
                        .as_u64()
                        .map_or_else(|| "不可用".into(), |n| n.to_string()),
                    number(mtu, "local_max_bytes", BAD)?,
                    number(mtu, "peer_max_bytes", BAD)?,
                )?;
                write_mtu_probe(out, mtu)?;
            }
            if let Some(reason) = mapping["last_rejection"].as_str() {
                writeln!(out, "    最近拒绝原因  {reason}")?;
            }
        }
    }
    Ok(())
}

fn show_peer(
    peer: &PeerView,
    view: &StatusView,
    monotonic: Option<u64>,
    out: &mut impl Write,
) -> Result<()> {
    writeln!(out)?;
    let node = short_node(peer.node);
    if let Some(name) = view.governance_names.get(peer.node) {
        writeln!(out, "对端  {} ({node})", name.escape_debug())?;
        writeln!(out, "  名称来源  治理 DNS")?;
        if let Some(local) = peer.name.filter(|name| !name.is_empty()) {
            writeln!(out, "  本地配置名  {}", local.escape_debug())?;
        }
    } else if let Some(name) = peer.name.filter(|name| !name.is_empty()) {
        writeln!(out, "对端  {} ({node})", name.escape_debug())?;
        writeln!(out, "  名称来源  本地成员配置")?;
    } else {
        writeln!(out, "对端  {node}")?;
    }
    // 邻居事实只对真邻居存在；不是邻居就不写这些行，免得被读成"没有 hop epoch"。
    if let Some(neighbor) = view.neighbors.get(peer.node) {
        if !neighbor.configured.is_empty() {
            writeln!(out, "  配置地址  {}", neighbor.configured.join(", "))?;
        }
        if !neighbor.live.is_empty() {
            writeln!(out, "  已验证邻居端点  {}", neighbor.live.join(", "))?;
        }
        writeln!(out, "  已安装逐跳密钥  {}", yes_no(neighbor.hop_epoch))?;
        writeln!(out, "  已验证地址对  {}", neighbor.validated_tuples)?;
        for pmtu in neighbor.pmtu {
            write!(
                out,
                "  PMTU  {} {} 套接字={} 状态={}",
                pmtu["family"].as_str().unwrap_or("?"),
                pmtu["address"].as_str().unwrap_or("?"),
                sample(pmtu["socket"].as_u64()),
                pmtu["state"].as_str().unwrap_or("未知"),
            )?;
            write_mtu_probe(out, pmtu)?;
        }
        for probe in neighbor.probes {
            let metrics = &probe["metrics"];
            writeln!(
                out,
                "  邻居探测  {} {} 套接字={} 往返时间(μs)={} 丢包率(ppm)={} 发出={} 收到={}",
                probe["transport"].as_str().unwrap_or("?"),
                probe["address"].as_str().unwrap_or("?"),
                sample(probe["socket"].as_u64()),
                sample(metrics["rtt_us"].as_u64()),
                sample(metrics["loss_ppm"].as_u64()),
                sample(metrics["probe_sent"].as_u64()),
                sample(metrics["probe_received"].as_u64())
            )?;
        }
    }
    if let Some(active) = peer.active_paths {
        writeln!(out, "  活动路径  {active}")?;
    }
    let mut paths = view
        .paths
        .iter()
        .filter(|path| path.peer == peer.node)
        .peekable();
    if paths.peek().is_none() {
        if peer.active_paths.is_some_and(|n| n > 0) {
            writeln!(out, "  已安装路径  未报告明细")?;
        } else {
            writeln!(out, "  已安装路径  无已报告明细")?;
        }
    }
    for path in paths {
        if path.direct() {
            writeln!(out, "  已安装路由  直连")?;
        } else if let Some(name) = view.governance_names.get(path.next_hop) {
            writeln!(
                out,
                "  已安装路由  经 {} ({}) 转发（治理 DNS 名）",
                name.escape_debug(),
                short_node(path.next_hop)
            )?;
        } else if let Some(name) = view
            .names
            .get(path.next_hop)
            .copied()
            .flatten()
            .filter(|name| !name.is_empty())
        {
            writeln!(
                out,
                "  已安装路由  经 {} ({}) 转发（本地成员配置名）",
                name.escape_debug(),
                short_node(path.next_hop)
            )?;
        } else {
            writeln!(out, "  已安装路由  经 {} 转发", short_node(path.next_hop))?;
        }
        write!(
            out,
            "  已安装路径  {} 承载={} 本地={}",
            path.path, path.kind, path.local,
        )?;
        if let Some(dev) = path.dev {
            write!(out, " 网卡={dev}")?;
        }
        writeln!(
            out,
            " 下一跳端点={} {}",
            path.remote,
            expiry(path.expires_at_ms, monotonic),
        )?;
        let transport = match path.kind.as_str() {
            "udp4" | "udp6" => Some("udp"),
            "tcp4" | "tcp6" => Some("tcp"),
            _ => None,
        };
        let probes = view
            .neighbors
            .get(path.next_hop)
            .into_iter()
            .flat_map(|neighbor| neighbor.probes);
        let mut matched = false;
        for probe in probes {
            if path.socket.is_some()
                && probe["socket"].as_u64() == path.socket
                && probe["address"].as_str() == Some(path.remote)
                && transport.is_some()
                && probe["transport"].as_str() == transport
            {
                matched = true;
                writeln!(
                    out,
                    "  首跳邻居探测  往返时间(μs)={}（邻居探测，非端到端）",
                    sample(probe["metrics"]["rtt_us"].as_u64())
                )?;
            }
        }
        if !matched {
            writeln!(out, "  首跳邻居探测  无匹配样本")?;
        }
        let Some(metrics) = view.metrics.get(path.path) else {
            writeln!(out, "  应用探测  往返时间(μs)=未知 丢包率(ppm)=未知")?;
            writeln!(out, "  观测流量  无路径计数记录")?;
            continue;
        };
        let tx_frames: u64 = metrics
            .transports
            .iter()
            .map(|counter| counter.tx_frames)
            .sum();
        let tx_bytes: u64 = metrics
            .transports
            .iter()
            .map(|counter| counter.tx_bytes)
            .sum();
        writeln!(
            out,
            "  本路径 DATA  发送帧={} 发送字节={} 接收帧={} 接收字节={}",
            tx_frames, tx_bytes, metrics.rx_frames, metrics.rx_bytes,
        )?;
        writeln!(
            out,
            "  应用探测  往返时间(μs)={} 丢包率(ppm)={}",
            sample(metrics.rtt_us),
            sample(metrics.loss_ppm),
        )?;
        if !metrics.silent() {
            writeln!(
                out,
                "  观测流量（累计）  {}",
                if metrics.via_relay {
                    "中继"
                } else {
                    "直连"
                }
            )?;
        } else {
            writeln!(out, "  观测流量（累计）  暂无")?;
        }
    }
    Ok(())
}

pub(super) fn stats(
    view: &StatusView,
    socket: &Path,
    snapshot: &Snapshot<'_>,
    out: &mut impl Write,
) -> Result<()> {
    writeln!(out, "Bee 运行统计")?;
    writeln!(out, "  控制入口  {}", socket.display())?;
    writeln!(out, "  数据格式  {SCHEMA}")?;
    writeln!(out, "  统计范围  当前进程（重启后清零）")?;
    match snapshot {
        Snapshot::Ready(statistics) => {
            writeln!(out, "  事件时间  {}", statistics.event_time)?;
            writeln!(out, "  单调时钟  {} ms", statistics.monotonic_ms)?;
        }
        Snapshot::Unavailable(reason) => {
            writeln!(out, "  统计快照不可用（{}）", reason.escape_debug())?;
        }
    }
    show_summary(view, out)?;
    if let Some(sockets) = view.mesh.get("udp_sockets") {
        const BAD: &str = "STATS_BAD_STATUS";
        for socket in sockets.as_array().ok_or_else(|| invalid(BAD))? {
            write!(
                out,
                "  UDP 套接字={} 本地={} cookie={} 统计范围=套接字存续期",
                number(socket, "socket", BAD)?,
                socket["local"].as_str().unwrap_or("未知"),
                socket["cookie"].as_str().unwrap_or("未知")
            )?;
            let receive = &socket["receive"];
            if receive.is_null() {
                writeln!(out, " 接收统计不可用")?;
            } else {
                writeln!(
                    out,
                    " 占用字节={} 缓冲区字节={} 套接字丢包={}",
                    number(receive, "memory_bytes", BAD)?,
                    number(receive, "buffer_bytes", BAD)?,
                    number(receive, "drops", BAD)?
                )?;
            }
        }
    }
    let Some(statistics) = snapshot.statistics() else {
        return Ok(());
    };
    for (title, values) in [
        ("累计计数", &statistics.counters),
        ("当前值", &statistics.gauges),
        ("丢弃原因", &statistics.drops),
    ] {
        if values.is_empty() {
            continue;
        }
        writeln!(out, "  {title}")?;
        for (name, value) in values {
            writeln!(out, "    {name}  {value}")?;
        }
    }
    writeln!(out, "  各传输方式")?;
    for (name, counters) in TRANSPORTS.iter().zip(&statistics.transports) {
        writeln!(
            out,
            "    {name} 发送帧={} 发送字节={} 接收帧={} 接收字节={}",
            counters.tx_frames, counters.tx_bytes, counters.rx_frames, counters.rx_bytes,
        )?;
    }
    Ok(())
}
