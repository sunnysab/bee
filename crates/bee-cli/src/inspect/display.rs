//! 成员状态和统计的终端展示，只消费已经取得的快照。
use super::{
    Backend, PeerView, SCHEMA, Snapshot, StatusView, TRANSPORTS, dataplane, flag, invalid, number,
    text,
};
use bee_core::Result;
use serde_json::Value;
use std::{io::Write, path::Path};

impl StatusView {
    fn capability(&self) -> &'static str {
        match (self.native, self.native_closed) {
            (false, _) => "absent",
            (true, true) => "closed",
            (true, false) => "open",
        }
    }

    /// 文本视图里的一行：策略名与它所隐含的 allowlist 事实分开写。
    fn policy_line(&self) -> &'static str {
        match self.policy {
            "direct" => "direct (no host allowlist; unicast targets only)",
            "file" => "file (declared host/endpoint allowlist)",
            _ => "unknown",
        }
    }
}

/// 可选的计数：字段缺失就是 0，不从别处推算。
fn count(value: &Value, key: &str) -> u64 {
    value.get(key).and_then(Value::as_u64).unwrap_or(0)
}

/// 没有样本时写 unknown；不拿 0 冒充 RTT 或丢包率。
fn sample(value: Option<u64>) -> String {
    value.map_or_else(|| "unknown".to_string(), |value| value.to_string())
}

fn write_mtu_probe(out: &mut impl Write, mtu: &Value) -> Result<()> {
    writeln!(
        out,
        " confirmed={} cap={} probe={} failures={} valid_for_ms={} event={}",
        sample(mtu["confirmed_frame_bytes"].as_u64()),
        sample(mtu["observed_cap_bytes"].as_u64()),
        sample(mtu["probe_size_bytes"].as_u64()),
        sample(mtu["probe_count"].as_u64()),
        sample(mtu["valid_for_ms"].as_u64()),
        mtu["last_event"].as_str().unwrap_or("unknown"),
    )?;
    Ok(())
}

fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

/// 过期时间：有 daemon 的单调毫秒就写相对秒，否则照实写绝对刻度。
fn expiry(expires_at_ms: u64, monotonic: Option<u64>) -> String {
    let Some(now) = monotonic else {
        return format!("expires at {expires_at_ms}ms");
    };
    let remaining = i128::from(expires_at_ms) - i128::from(now);
    let seconds = remaining / 1000;
    if remaining >= 0 {
        format!("expires in {seconds}s")
    } else {
        format!("expired {}s ago", -seconds)
    }
}

fn show_connectivity(status: &Value, out: &mut impl Write) -> Result<()> {
    let Some(connectivity) = status.get("connectivity").filter(|v| v.is_object()) else {
        return Ok(());
    };
    writeln!(out, "  connectivity:")?;
    let dht = &connectivity["dht"];
    if let Some(enabled) = dht["enabled"].as_bool() {
        let state = if dht["feature_available"].as_bool() == Some(false) {
            "unavailable"
        } else if enabled {
            "enabled"
        } else {
            "disabled"
        };
        write!(out, "    dht: {state}")?;
        if enabled {
            if let Some(hints) = dht["hints_count"].as_u64() {
                write!(out, " hints={hints}")?;
            }
            if let Some(error) = dht["last_error"].as_str() {
                write!(out, " lookup_error={error}")?;
            }
            if dht["announce_enabled"].as_bool() == Some(true) {
                write!(out, " announce=enabled")?;
            }
            if let Some(error) = dht["last_announce_error"].as_str() {
                write!(out, " announce_error={error}")?;
            }
        }
        writeln!(out)?;
    }
    if let Some(mapping) = connectivity.get("mapping") {
        match (mapping["local"].as_str(), mapping["external"].as_str()) {
            (Some(local), Some(external)) => {
                writeln!(out, "    mapping: {local} -> {external} (gateway reported)")?;
            }
            _ => writeln!(out, "    mapping: no active observation")?,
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
            writeln!(out, "    stun: no active observations")?;
        } else {
            for (socket, endpoint) in endpoints {
                writeln!(out, "    stun: socket={socket} external={endpoint}")?;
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
        writeln!(
            out,
            "    punch: rounds={} with_proved_tuple={proved}",
            punch.len()
        )?;
    }
    Ok(())
}

fn show_dataplane(status: &Value, out: &mut impl Write) -> Result<()> {
    let Some(view) = dataplane(status) else {
        if status.get("kernel_endpoint").is_some() || status.get("kernel_relay").is_some() {
            writeln!(out, "  dataplane: unknown")?;
        }
        return Ok(());
    };
    write!(out, "  dataplane: role={}", view.role)?;
    if let Some(requested) = view.requested {
        write!(out, " requested={requested}")?;
    }
    match view.backend {
        Backend::Userspace => writeln!(out, " backend=userspace")?,
        Backend::Fallback(code) => writeln!(out, " backend=userspace fallback={code}")?,
        Backend::Pending => writeln!(out, " backend=kernel binding=unconfirmed")?,
        Backend::Unavailable(error) => {
            writeln!(out, " backend=kernel binding=unknown error={error}")?
        }
        Backend::Endpoint(n) => {
            writeln!(out, " backend=kernel binding=active active_endpoints={n}")?
        }
        Backend::Relay => writeln!(out, " backend=kernel binding=active")?,
    }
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
    let direct = view.direct_paths();
    writeln!(out, "interface: bee")?;
    writeln!(out, "  control socket: {}", socket.display())?;
    writeln!(out, "  members: {}", view.members)?;
    show_dataplane(status, out)?;
    writeln!(
        out,
        "  routes: {} (direct {direct}, relay {})",
        view.paths.len(),
        view.paths.len() - direct,
    )?;
    // status 最多报告 64 条路径；被截断时明说，免得读成只有这些。
    if view.paths_total > view.paths.len() as u64 {
        writeln!(
            out,
            "  paths reported: {} of {}",
            view.paths.len(),
            view.paths_total
        )?;
    }
    writeln!(
        out,
        "  bridge: reads={} writes={} dropped={} sent={} queued={}",
        count(&view.bridge, "reads"),
        count(&view.bridge, "writes"),
        count(&view.bridge, "dropped"),
        count(&view.bridge, "sent"),
        count(&view.bridge, "queued_packets"),
    )?;
    writeln!(
        out,
        "  mesh: sent_data={} delivered={} dropped={}",
        count(&view.mesh, "sent_data"),
        count(&view.mesh, "delivered"),
        count(&view.mesh, "dropped"),
    )?;
    if view.mesh.get("reassembly_expired").is_some() {
        writeln!(
            out,
            "  reassembly: expired={} evicted={}",
            number(&view.mesh, "reassembly_expired", BAD)?,
            number(&view.mesh, "reassembly_evicted", BAD)?,
        )?;
    }
    for name in ["path_wait", "aggregate_queue"] {
        let Some(queue) = view.bridge.get(name) else {
            continue;
        };
        let sent = number(queue, "sent", BAD)?;
        let total = number(queue, "total_wait_ms", BAD)?;
        write!(
            out,
            "  {name}: pending={} sent={sent} avg_ms={} max_ms={} full={} invalidated={} send_failed={}",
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
                " expired={}",
                number(&view.bridge, "path_wait_expired", BAD)?
            )?;
        }
        writeln!(out)?;
    }
    let frames_too_small = count(&view.mesh["drop_reasons"], "MTU_TOO_SMALL");
    if frames_too_small > 0 {
        writeln!(out, "  mtu: frames_too_small={frames_too_small}")?;
    }
    writeln!(out, "  native capability: {}", view.capability())?;
    writeln!(out, "  transport policy: {}", view.policy_line())?;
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
            let role = text(mapping, "role", BAD)?;
            let handshake = text(mapping, "handshake", BAD)?;
            writeln!(
                out,
                "  peering: {context} role={role} gateway={gateway} handshake={handshake}"
            )?;
            if let Some(keepalive) = mapping.get("keepalive") {
                writeln!(
                    out,
                    "    peering keepalive: interval_ms={} pending={} deprioritized={} local_mtu_blocked={} remote_mtu_blocked={}",
                    number(keepalive, "interval_ms", BAD)?,
                    number(keepalive, "pending", BAD)?,
                    yes_no(flag(keepalive, "deprioritized", BAD)?),
                    yes_no(flag(keepalive, "local_mtu_blocked", BAD)?),
                    yes_no(flag(keepalive, "remote_mtu_blocked", BAD)?)
                )?;
            }
            if let Some(dns) = mapping.get("dns") {
                let state = text(dns, "state", BAD)?;
                write!(out, "    peering dns: state={state}")?;
                if state == "ready" {
                    write!(out, " candidates={}", number(dns, "candidates", BAD)?)?;
                }
                writeln!(out)?;
            }
            if let Some(declaration) = mapping.get("declaration") {
                let auto = flag(declaration, "auto_renew", BAD)?;
                write!(
                    out,
                    "    peering declaration: phase={} auto_renew={} local_expires={} remote_expires={}",
                    text(declaration, "phase", BAD)?,
                    yes_no(auto),
                    number(declaration, "local_expires", BAD)?,
                    number(declaration, "remote_expires", BAD)?,
                )?;
                if auto {
                    write!(
                        out,
                        " local_declaration_expires={}",
                        number(declaration, "local_declaration_expires", BAD)?
                    )?;
                }
                writeln!(out)?;
            }
            if let Some(transit) = mapping.get("transit") {
                writeln!(
                    out,
                    "    peering transit: configured={} earliest_expires={} expired={} withdrawn={} root_revoked={} pending_ack={}",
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
                    "    peering control: sessions_established={} continuous_rekeys={} keepalive_sent={} keepalive_acked={}",
                    number(control, "sessions_established", BAD)?,
                    number(control, "continuous_rekeys", BAD)?,
                    number(control, "keepalive_sent", BAD)?,
                    number(control, "keepalive_acked", BAD)?,
                )?;
            }
            if let Some(traffic) = mapping.get("traffic").filter(|value| !value.is_null()) {
                writeln!(
                    out,
                    "    peering DATA: tx_frames={} tx_bytes={} rx_frames={} rx_bytes={}",
                    number(traffic, "tx_frames", BAD)?,
                    number(traffic, "tx_bytes", BAD)?,
                    number(traffic, "rx_frames", BAD)?,
                    number(traffic, "rx_bytes", BAD)?,
                )?;
                if traffic.get("tx_packets").is_some() {
                    writeln!(
                        out,
                        "    peering IP: tx_packets={} tx_fragmented_packets={} rx_packets={} rx_reassembled_packets={}",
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
                    "    peering pmtu: {} socket={} state={} budget={} local_max={} peer_max={}",
                    text(mtu, "family", BAD)?,
                    sample(mtu["socket"].as_u64()),
                    text(mtu, "state", BAD)?,
                    mtu["frame_budget"]
                        .as_u64()
                        .map_or_else(|| "unusable".into(), |n| n.to_string()),
                    number(mtu, "local_max_bytes", BAD)?,
                    number(mtu, "peer_max_bytes", BAD)?,
                )?;
                write_mtu_probe(out, mtu)?;
            }
            if let Some(reason) = mapping["last_rejection"].as_str() {
                writeln!(out, "    last rejection: {reason}")?;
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
    let node = &peer.node;
    let short = |len| {
        node.get(..len)
            .filter(|prefix| prefix.is_ascii())
            .map(|prefix| format!("{prefix}…"))
            .unwrap_or_else(|| node.clone())
    };
    if let Some(name) = &peer.name {
        writeln!(out, "peer: {} ({})", name, short(8))?;
    } else {
        writeln!(out, "peer: {}", short(16))?;
    }
    // 邻居事实只对真邻居存在；不是邻居就不写这些行，免得被读成"没有 hop epoch"。
    if let Some(neighbor) = view.neighbors.get(&peer.node) {
        if !neighbor.configured.is_empty() {
            writeln!(out, "  configured: {}", neighbor.configured.join(", "))?;
        }
        if !neighbor.live.is_empty() {
            writeln!(out, "  live endpoints: {}", neighbor.live.join(", "))?;
        }
        writeln!(out, "  hop epoch: {}", yes_no(neighbor.hop_epoch))?;
        writeln!(out, "  validated tuples: {}", neighbor.validated_tuples)?;
        for pmtu in &neighbor.pmtu {
            write!(
                out,
                "  pmtu: {} {} socket={} state={}",
                pmtu["family"].as_str().unwrap_or("?"),
                pmtu["address"].as_str().unwrap_or("?"),
                sample(pmtu["socket"].as_u64()),
                pmtu["state"].as_str().unwrap_or("unknown"),
            )?;
            write_mtu_probe(out, pmtu)?;
        }
        for probe in &neighbor.probes {
            let metrics = &probe["metrics"];
            writeln!(
                out,
                "  neighbor probe: {} {} socket={} rtt_us={} loss_ppm={} probe={}/{}",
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
        writeln!(out, "  active paths: {active}")?;
    }
    let mut paths = view
        .paths
        .iter()
        .filter(|path| path.peer == peer.node)
        .peekable();
    if paths.peek().is_none() {
        if peer.active_paths.is_some_and(|n| n > 0) {
            writeln!(out, "  route: not reported")?;
        } else {
            writeln!(out, "  route: none")?;
        }
    }
    for path in paths {
        if path.direct() {
            writeln!(out, "  route: direct")?;
        } else {
            writeln!(out, "  route: relay via {}", path.next_hop)?;
        }
        write!(
            out,
            "  path: {} kind={} local={}",
            path.path, path.kind, path.local,
        )?;
        if let Some(dev) = &path.dev {
            write!(out, " dev={dev}")?;
        }
        writeln!(
            out,
            " remote={} {}",
            path.remote,
            expiry(path.expires_at_ms, monotonic),
        )?;
        let Some(metrics) = view.metrics.get(&path.path) else {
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
            "  member DATA (this path): tx_frames={} tx_bytes={} rx_frames={} rx_bytes={}",
            tx_frames, tx_bytes, metrics.rx_frames, metrics.rx_bytes,
        )?;
        writeln!(
            out,
            "  application probe: rtt_us={} loss_ppm={}",
            sample(metrics.rtt_us),
            sample(metrics.loss_ppm),
        )?;
        if !metrics.silent() {
            writeln!(out, "  observed: {}", metrics.observed())?;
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
    let direct = view.direct_paths();
    writeln!(out, "interface: bee")?;
    writeln!(out, "  control socket: {}", socket.display())?;
    writeln!(out, "  schema: {SCHEMA}")?;
    writeln!(out, "  scope: process_lifetime (reset on process_restart)")?;
    match snapshot {
        Snapshot::Ready(statistics) => {
            writeln!(out, "  event_time: {}", statistics.event_time)?;
            writeln!(out, "  monotonic_ms: {}", statistics.monotonic_ms)?;
        }
        Snapshot::Unavailable(reason) => {
            writeln!(out, "  statistics: unavailable ({reason})")?;
        }
    }
    writeln!(out, "  members: {}", view.members)?;
    writeln!(
        out,
        "  routes: {} (direct {direct}, relay {})",
        view.paths.len(),
        view.paths.len() - direct,
    )?;
    writeln!(out, "  native capability: {}", view.capability())?;
    writeln!(out, "  transport policy: {}", view.policy_line())?;
    if let Some(sockets) = view.mesh.get("udp_sockets") {
        const BAD: &str = "STATS_BAD_STATUS";
        for socket in sockets.as_array().ok_or_else(|| invalid(BAD))? {
            write!(
                out,
                "  udp socket={} local={} cookie={} scope=socket_lifetime",
                number(socket, "socket", BAD)?,
                socket["local"].as_str().unwrap_or("unknown"),
                socket["cookie"].as_str().unwrap_or("unknown")
            )?;
            let receive = &socket["receive"];
            if receive.is_null() {
                writeln!(out, " receive=unavailable")?;
            } else {
                writeln!(
                    out,
                    " memory_bytes={} buffer_bytes={} socket_drops={}",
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
        ("counters", &statistics.counters),
        ("gauges", &statistics.gauges),
        ("drops", &statistics.drops),
    ] {
        if values.is_empty() {
            continue;
        }
        writeln!(out, "  {title}:")?;
        for (name, value) in values {
            writeln!(out, "    {name}: {value}")?;
        }
    }
    writeln!(out, "  transports:")?;
    for (name, counters) in TRANSPORTS.iter().zip(&statistics.transports) {
        writeln!(
            out,
            "    {name} tx_frames={} tx_bytes={} rx_frames={} rx_bytes={}",
            counters.tx_frames, counters.tx_bytes, counters.rx_frames, counters.rx_bytes,
        )?;
    }
    Ok(())
}
