//! 成员状态和统计的终端展示，只消费已经取得的快照。
use super::{PeerView, SCHEMA, Snapshot, StatusView, TRANSPORTS};
use crate::dataplane::{Backend, dataplane};
use bee::{
    ConnectivitySummary, DhtStatus, GatewayDnsStatus, MtuStatus, PeeringHandshakeState, PeeringRole, PeeringStatus,
    PlatformStatus,
};
use bee_core::Result;
use std::{collections::BTreeSet, io::Write, path::Path};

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

fn hex_bytes(bytes: &[u8]) -> String {
    bee_core::encoding::hex(bytes)
}

/// 没有样本时写未知；不拿 0 冒充 RTT 或丢包率。
fn sample(value: Option<u64>) -> String {
    value.map_or_else(|| "未知".to_string(), |value| value.to_string())
}

fn write_mtu_probe(out: &mut impl Write, mtu: &MtuStatus) -> Result<()> {
    writeln!(
        out,
        " 已确认={} 观测上限={} 探测={} 失败次数={} 有效期(ms)={} 事件={}",
        sample(mtu.confirmed_frame_bytes.map(u64::from)),
        sample(mtu.observed_cap_bytes.map(|value| value as u64)),
        sample(mtu.probe_size_bytes.map(u64::from)),
        sample(Some(mtu.probe_count as u64)),
        sample(mtu.valid_for_ms),
        mtu.last_event,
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

fn show_connectivity(connectivity: Option<&ConnectivitySummary>, out: &mut impl Write) -> Result<()> {
    let Some(connectivity) = connectivity else {
        return Ok(());
    };
    writeln!(out, "  连通性")?;
    match &connectivity.dht {
        DhtStatus::Unsupported(_) => writeln!(out, "    DHT  不可用")?,
        DhtStatus::Available(dht) => {
            let state = if dht.enabled { "已启用" } else { "已禁用" };
            write!(out, "    DHT  {state}")?;
            if dht.enabled {
                if let Some(hints) = dht.hints_count {
                    write!(out, " 候选={hints}")?;
                }
                if let Some(error) = &dht.last_error {
                    write!(out, " 查询错误={error}")?;
                }
                if dht.announce_enabled {
                    write!(out, " 公告=已启用")?;
                }
                if let Some(error) = &dht.last_announce_error {
                    write!(out, " 公告错误={error}")?;
                }
            }
            writeln!(out)?;
        }
    }
    if let Some(mapping) = &connectivity.mapping {
        writeln!(
            out,
            "    端口映射  {} -> {}（网关报告）",
            mapping.local, mapping.external
        )?;
    } else {
        writeln!(out, "    端口映射  暂无有效观测")?;
    }
    let mut endpoints = BTreeSet::new();
    for entry in &connectivity.stun {
        endpoints.insert((entry.socket, entry.external.to_string()));
    }
    if endpoints.is_empty() {
        writeln!(out, "    STUN  暂无有效观测")?;
    } else {
        for (socket, endpoint) in endpoints {
            writeln!(out, "    STUN  套接字={socket} 外部地址={endpoint}")?;
        }
    }
    let proved = connectivity
        .punch
        .iter()
        .filter(|round| round.candidates.iter().any(|candidate| candidate.proved))
        .count();
    writeln!(out, "    打洞  轮数={} 已验证轮数={proved}", connectivity.punch.len())?;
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

pub(super) fn show(socket: &Path, monotonic: Option<u64>, view: &StatusView, out: &mut impl Write) -> Result<()> {
    writeln!(out, "Bee 成员状态")?;
    writeln!(out, "  控制入口  {}", socket.display())?;
    show_summary(view, out)?;
    match view.governance_dns {
        Some(dns) => match &dns.domain {
            Some(domain) => writeln!(out, "  治理 DNS 域  {}", domain.escape_debug())?,
            None => writeln!(out, "  治理 DNS 域  未声明")?,
        },
        None => writeln!(out, "  治理 DNS 名与域  不可用")?,
    }
    show_dataplane(&view.platform, out)?;
    if let Some(multicast) = view.multicast {
        writeln!(out, "  组播  {}", if multicast.enabled { "已启用" } else { "未启用" })?;
    }
    writeln!(
        out,
        "  网桥  读取={} 写入={} 丢弃={} 已发送={} 排队={}",
        view.bridge.reads, view.bridge.writes, view.bridge.dropped, view.bridge.sent, view.bridge.queued_packets,
    )?;
    writeln!(
        out,
        "  组网转发  发送数据={} 已交付={} 丢弃={}",
        view.mesh.sent_data, view.mesh.delivered, view.mesh.dropped,
    )?;
    writeln!(
        out,
        "  分片重组  过期={} 淘汰={}",
        view.mesh.reassembly_expired, view.mesh.reassembly_evicted,
    )?;
    for (queue, title, with_expired) in [
        (&view.bridge.path_wait, "路径等待", true),
        (&view.bridge.aggregate_queue, "聚合队列", false),
    ] {
        let sent = queue.sent;
        let total = queue.total_wait_ms;
        write!(
            out,
            "  {title}  等待={} 已发送={sent} 平均等待(ms)={} 最长等待(ms)={} 队列满={} 失效={} 发送失败={}",
            queue.pending,
            sample(total.checked_div(sent)),
            queue.max_wait_ms,
            queue.full,
            queue.invalidated,
            queue.send_failed,
        )?;
        if with_expired {
            write!(out, " 过期={}", view.bridge.path_wait_expired)?;
        }
        writeln!(out)?;
    }
    if let Some(frames_too_small) = view
        .mesh
        .drop_reasons
        .get("MTU_TOO_SMALL")
        .copied()
        .filter(|count| *count > 0)
    {
        writeln!(out, "  MTU  帧空间不足={frames_too_small}")?;
    }
    show_connectivity(view.connectivity, out)?;
    show_peering(view.peering, out)?;
    for peer in &view.peers {
        show_peer(peer, view, monotonic, out)?;
    }
    Ok(())
}

fn show_peering(peering: Option<&PeeringStatus>, out: &mut impl Write) -> Result<()> {
    let Some(peering) = peering else {
        return Ok(());
    };
    for relation in &peering.relations {
        writeln!(
            out,
            "  跨网关系  {} 活跃={} 已选路径={} 已转发={}帧/{} 目标交付={}",
            relation.relation,
            yes_no(relation.active),
            yes_no(relation.selected_path),
            relation.forwarded_frames,
            relation.forwarded_bytes,
            relation
                .target_delivered
                .map_or_else(|| "未知".to_owned(), |value| value.to_string()),
        )?;
        writeln!(
            out,
            "    用途  发现={} 访问={} 中继={} 资源={}",
            relation.discovery.state, relation.access.state, relation.relay.state, relation.resources.state,
        )?;
        writeln!(
            out,
            "    材料  本网成员凭据={} 对端访问凭据={} 目录={} 远端成员={} 候选={}",
            yes_no(relation.local_member_credential),
            relation.peer_access_credentials,
            yes_no(relation.has_directory),
            relation.remote_members,
            relation.peer_candidates,
        )?;
        writeln!(
            out,
            "    路径  关系会话={} 隐私会话={} 网关会话={} 转发路由={} 就绪路径={} 活跃流={}",
            relation.relation_sessions,
            relation.privacy_member_sessions,
            relation.gateway_sessions,
            relation.forward_routes,
            relation.ready_paths,
            relation.active_flows,
        )?;
        if !relation.missing.is_empty() {
            writeln!(out, "    缺失  {}", relation.missing.join(","))?;
        }
    }
    for mapping in &peering.mappings {
        let context = hex_bytes(&mapping.context);
        let gateway = hex_bytes(&mapping.local_gateway);
        let role = match mapping.role {
            PeeringRole::Gateway => "网关",
            PeeringRole::Member => "成员",
        };
        let handshake = match mapping.handshake {
            PeeringHandshakeState::Waiting => "waiting",
            PeeringHandshakeState::Handshaking => "handshaking",
            PeeringHandshakeState::Established => "established",
            PeeringHandshakeState::NotApplicable => "not_applicable",
        };
        let handshake = match handshake {
            "handshaking" => "握手中",
            "established" => "已建立",
            "idle" => "空闲",
            other => other,
        };
        writeln!(out, "  跨网连接  {context} 角色={role} 网关={gateway} 握手={handshake}")?;
        if let Some(keepalive) = &mapping.keepalive {
            writeln!(
                out,
                "    跨网保活  间隔(ms)={} 等待={} 已降级={} 本地MTU受限={} 远端MTU受限={}",
                keepalive.interval_ms,
                keepalive.pending,
                yes_no(keepalive.deprioritized),
                yes_no(keepalive.local_mtu_blocked),
                yes_no(keepalive.remote_mtu_blocked),
            )?;
        }
        if let Some(dns) = &mapping.dns {
            let state = match dns {
                GatewayDnsStatus::Pending => "pending",
                GatewayDnsStatus::Unavailable => "unavailable",
                GatewayDnsStatus::Filtered => "filtered",
                GatewayDnsStatus::Ready { .. } => "ready",
            };
            write!(out, "    跨网 DNS  状态={state}")?;
            if let GatewayDnsStatus::Ready { candidates } = dns {
                write!(out, " 候选={candidates}")?;
            }
            writeln!(out)?;
        }
        if let Some(declaration) = &mapping.declaration {
            write!(
                out,
                "    跨网声明  阶段={} 自动续期={} 本地过期时间={} 远端过期时间={}",
                declaration.phase,
                yes_no(declaration.auto_renew),
                declaration.local_expires,
                declaration.remote_expires,
            )?;
            if declaration.auto_renew {
                write!(
                    out,
                    " 本地声明过期时间={}",
                    sample(declaration.local_declaration_expires)
                )?;
            }
            writeln!(out)?;
        }
        if let Some(transit) = &mapping.transit {
            writeln!(
                out,
                "    跨网过境  已配置={} 最早过期时间={} 过期={} 已撤回={} 根已撤销={} 待确认={}",
                transit.configured,
                transit.earliest_expires,
                transit.expired,
                transit.withdrawn,
                transit.root_revoked,
                transit.pending_ack,
            )?;
        }
        if let Some(control) = &mapping.control {
            writeln!(
                out,
                "    跨网控制  已建立会话={} 连续换钥={} 已发保活={} 已确认保活={}",
                control.sessions_established,
                control.continuous_rekeys,
                control.keepalive_sent,
                control.keepalive_acked,
            )?;
        }
        if let Some(traffic) = &mapping.traffic {
            writeln!(
                out,
                "    跨网 DATA  发送帧={} 发送字节={} 接收帧={} 接收字节={}",
                traffic.tx_frames, traffic.tx_bytes, traffic.rx_frames, traffic.rx_bytes,
            )?;
            writeln!(
                out,
                "    跨网 IP  发送包={} 分片发送={} 接收包={} 重组接收={}",
                traffic.tx_packets, traffic.tx_fragmented_packets, traffic.rx_packets, traffic.rx_reassembled_packets,
            )?;
            if traffic.relay_tx_frames != 0 || traffic.relay_rx_frames != 0 {
                writeln!(
                    out,
                    "    异网中继  发送帧={} 发送字节={} 接收帧={} 接收字节={}",
                    traffic.relay_tx_frames, traffic.relay_tx_bytes, traffic.relay_rx_frames, traffic.relay_rx_bytes,
                )?;
            }
        }
        if let Some(mtu) = &mapping.pmtu {
            write!(
                out,
                "    跨网 PMTU  {} 套接字={} 状态={} 帧预算={} 本地上限={} 对端上限={}",
                mtu.base.family,
                sample(Some(mtu.base.socket as u64)),
                mtu.base.state,
                mtu.frame_budget.map_or_else(|| "不可用".into(), |n| n.to_string()),
                mtu.local_max_bytes,
                mtu.peer_max_bytes,
            )?;
            write_mtu_probe(out, &mtu.base)?;
        }
        if let Some(reason) = &mapping.last_rejection {
            writeln!(out, "    最近拒绝原因  {reason}")?;
        }
    }
    Ok(())
}

fn show_peer(peer: &PeerView, view: &StatusView, monotonic: Option<u64>, out: &mut impl Write) -> Result<()> {
    writeln!(out)?;
    let node = short_node(&peer.node);
    if let Some(name) = view.governance_names.get(&peer.node) {
        writeln!(out, "对端  {} ({node})", name.escape_debug())?;
        writeln!(out, "  名称来源  治理 DNS")?;
        if let Some(local) = peer.name.as_deref().filter(|name| !name.is_empty()) {
            writeln!(out, "  本地配置名  {}", local.escape_debug())?;
        }
    } else if let Some(name) = peer.name.as_deref().filter(|name| !name.is_empty()) {
        writeln!(out, "对端  {} ({node})", name.escape_debug())?;
        writeln!(out, "  名称来源  本地成员配置")?;
    } else {
        writeln!(out, "对端  {node}")?;
    }
    // 邻居事实只对真邻居存在；不是邻居就不写这些行，免得被读成"没有 hop epoch"。
    if let Some(neighbor) = view.neighbors.get(&peer.node) {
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
                pmtu.base.family,
                pmtu.address,
                sample(Some(pmtu.base.socket as u64)),
                pmtu.base.state,
            )?;
            write_mtu_probe(out, &pmtu.base)?;
        }
        for probe in neighbor.probes {
            let metrics = &probe.metrics;
            writeln!(
                out,
                "  邻居探测  {} {} 套接字={} 往返时间(μs)={} 丢包率(ppm)={} 发出={} 收到={}",
                probe.transport,
                probe.address,
                sample(Some(probe.socket as u64)),
                sample(metrics.rtt_us.map(u64::from)),
                sample(metrics.loss_ppm.map(u64::from)),
                metrics.probe_sent,
                metrics.probe_received,
            )?;
        }
    }
    if let Some(active) = peer.active_paths {
        writeln!(out, "  活动路径  {active}")?;
    }
    let mut paths = view.paths.iter().filter(|path| path.peer == peer.node).peekable();
    if paths.peek().is_none() {
        if peer.active_paths.is_some_and(|n| n > 0) {
            writeln!(out, "  已安装路径  未报告明细")?;
        } else {
            writeln!(out, "  已安装路径  无已报告明细")?;
        }
    }
    for path in paths {
        let relay = view.peering.and_then(|peering| {
            let remote = path.remote.parse::<std::net::SocketAddr>().ok()?;
            peering
                .relay
                .peers
                .iter()
                .find(|binding| binding.synthetic == remote && hex_bytes(&binding.peer) == path.next_hop)
        });
        if let Some(binding) = relay {
            writeln!(
                out,
                "  已安装路由  异网中继 {} 网络={}",
                short_node(&hex_bytes(&binding.relay)),
                hex_bytes(&binding.remote_network)
            )?;
        } else if path.direct() {
            writeln!(out, "  已安装路由  直连")?;
        } else if let Some(name) = view.governance_names.get(&path.next_hop) {
            writeln!(
                out,
                "  已安装路由  经 {} ({}) 转发（治理 DNS 名）",
                name.escape_debug(),
                short_node(&path.next_hop)
            )?;
        } else if let Some(name) = view
            .names
            .get(&path.next_hop)
            .and_then(|name| name.as_deref())
            .filter(|name| !name.is_empty())
        {
            writeln!(
                out,
                "  已安装路由  经 {} ({}) 转发（本地成员配置名）",
                name.escape_debug(),
                short_node(&path.next_hop)
            )?;
        } else {
            writeln!(out, "  已安装路由  经 {} 转发", short_node(&path.next_hop))?;
        }
        write!(
            out,
            "  已安装路径  {} 承载={} 本地={}",
            path.path, path.kind, path.local,
        )?;
        if let Some(dev) = &path.dev {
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
            .get(&path.next_hop)
            .into_iter()
            .flat_map(|neighbor| neighbor.probes);
        let mut matched = false;
        for probe in probes {
            if path.socket == Some(probe.socket as u64)
                && probe.address.to_string() == path.remote
                && transport == Some(probe.transport.as_str())
            {
                matched = true;
                writeln!(
                    out,
                    "  首跳邻居探测  往返时间(μs)={}（邻居探测，非端到端）",
                    sample(probe.metrics.rtt_us.map(u64::from))
                )?;
            }
        }
        if !matched {
            writeln!(out, "  首跳邻居探测  无匹配样本")?;
        }
        let Some(metrics) = view.metrics.get(path.path.as_str()) else {
            writeln!(out, "  应用探测  往返时间(μs)=未知 丢包率(ppm)=未知")?;
            writeln!(out, "  观测流量  无路径计数记录")?;
            continue;
        };
        let tx_frames: u64 = metrics.transports.iter().map(|counter| counter.tx_frames).sum();
        let tx_bytes: u64 = metrics.transports.iter().map(|counter| counter.tx_bytes).sum();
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
                if relay.is_some() {
                    "异网中继"
                } else if metrics.via_relay {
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

pub(super) fn stats(view: &StatusView, socket: &Path, snapshot: &Snapshot<'_>, out: &mut impl Write) -> Result<()> {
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
    for socket in &view.mesh.udp_sockets {
        write!(
            out,
            "  UDP 套接字={} 本地={} cookie={} 统计范围=套接字存续期",
            socket.socket,
            socket.local.map_or_else(|| "未知".into(), |local| local.to_string()),
            socket.cookie.as_deref().unwrap_or("未知"),
        )?;
        match &socket.receive {
            None => writeln!(out, " 接收统计不可用")?,
            Some(receive) => writeln!(
                out,
                " 占用字节={} 缓冲区字节={} 套接字丢包={}",
                receive.memory_bytes, receive.buffer_bytes, receive.drops,
            )?,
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
