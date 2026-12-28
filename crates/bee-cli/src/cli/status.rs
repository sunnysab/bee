//! 本地成员状态摘要，不发起网络探测。
use anyhow::{Context, Result};
use bee::network_registry::{self, Instance};
use serde_json::json;
use std::{path::PathBuf, process::ExitCode};

/// 查看当前实例、业务地址、运行模式和连接
#[derive(clap::Args)]
pub(super) struct Status {
    /// 通过公开注册表选择实例
    #[arg(conflicts_with = "socket", value_name = "NAME")]
    instance: Option<Instance>,
    /// 直接指定本地控制入口
    #[arg(long, value_name = "PATH")]
    socket: Option<PathBuf>,
    /// 展开已安装路径与计数
    #[arg(short, long)]
    verbose: bool,
    /// 输出 JSON
    #[arg(long)]
    json: bool,
}

pub(super) fn run(options: Status) -> ExitCode {
    match show(options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("STATUS_FAILED: {error:#}");
            ExitCode::FAILURE
        }
    }
}

pub(super) fn describe_dht(dht: Option<&bee::DhtStatus>) -> String {
    let dht = match dht {
        None => return "未知（节点未报告）".into(),
        Some(bee::DhtStatus::Unsupported(_)) => return "节点未编译 DHT 支持".into(),
        Some(bee::DhtStatus::Available(dht)) if !dht.enabled => return "已禁用".into(),
        Some(bee::DhtStatus::Available(dht)) => dht,
    };
    let family = |value: &Option<bee::DhtFamilyStatus>| {
        value.as_ref().map_or_else(
            || "未报告".to_owned(),
            |f| {
                format!(
                    "{} 候选={} 查询错误={} 公告错误={}",
                    f.state,
                    f.hints_count,
                    f.error.as_deref().unwrap_or("-"),
                    f.announce_error.as_deref().unwrap_or("-")
                )
            },
        )
    };
    format!(
        "{}，IPv4={}，IPv6={}，最近查询错误={}，最近公告错误={}",
        if dht.partial { "部分可用" } else { "已启用" },
        family(&dht.ipv4),
        family(&dht.ipv6),
        dht.last_error.as_deref().unwrap_or("-"),
        dht.last_announce_error.as_deref().unwrap_or("-")
    )
}

fn readiness(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "就绪",
        Some(false) => "未就绪",
        None => "未知",
    }
}

fn show(options: Status) -> Result<()> {
    let (instance, socket) = match options.socket {
        Some(socket) => (None, socket),
        None => {
            let registry = network_registry::load_public(&network_registry::directory())?;
            let entry = registry.select(options.instance.as_ref())?;
            (
                Some(entry.instance.clone()),
                entry.member_socket.clone().context("实例未配置成员控制入口")?,
            )
        }
    };
    let client = bee::Client::new(&socket);
    let status = client.status().context("无法读取节点状态")?;
    let view = client.local_control().status().context("无法读取成员状态")?;
    let node = &status.node;
    let scheduler = &view.scheduler;
    let resources = &view.diagnostics.resources;
    let run_mode = status.mode.as_deref().or(view.mode.as_deref());
    // v1 的 mode 在节点未报告运行模式时表示数据面，不能用来推断是否接管宿主网络。
    let mode = status.mode.as_deref().unwrap_or_else(|| {
        match (
            view.kernel_endpoint.as_ref().is_some_and(|k| k.active),
            view.kernel_relay.as_ref().is_some_and(|k| k.active),
        ) {
            (true, true) => "kernel_endpoint+relay",
            (true, false) => "kernel_endpoint",
            (false, true) => "kernel_relay",
            _ => "userspace",
        }
    });
    let dht = status
        .connectivity_summary
        .as_ref()
        .or(view.connectivity.as_ref())
        .or(view.connectivity_summary.as_ref())
        .map(|summary| &summary.dht);
    let peers = &view.diagnostics.reachable;
    let mut issues = Vec::new();
    if status.ready == Some(false) {
        issues.push("节点未就绪".to_owned());
    }
    if status.platform.business_materialized == Some(false) {
        issues.push("业务未物化".to_owned());
    }
    if !node.management_ready {
        issues.push("治理未就绪".to_owned());
    }
    if !node.address_forwarding_ready {
        issues.push("地址转发未就绪".to_owned());
    }
    if node.ipv4.is_none() && node.ipv6.is_none() {
        issues.push("尚无业务地址".to_owned());
    }
    if scheduler.bind_stale {
        issues.push("路径绑定已过期".to_owned());
    }
    for kernel in [&view.kernel_endpoint, &view.kernel_relay].into_iter().flatten() {
        if let Some(reason) = &kernel.fallback_reason {
            issues.push(format!("内核回退：{reason}"));
        }
    }
    if let Some(peering) = &view.peering {
        let count = peering
            .relations
            .iter()
            .filter(|r| !r.active || !r.missing.is_empty())
            .count();
        if count > 0 {
            issues.push(format!("{count} 条跨网关系未激活或缺少条件"));
        }
    }
    if options.json {
        let mut summary = json!({
            "schema": "bee.status.v1", "instance": instance, "alias": view.alias,
            "network_id": bee_core::encoding::hex(&node.network_id),
            "ipv4": node.ipv4, "ipv6": node.ipv6, "mode": mode, "policy": view.policy,
            "connections": {"sessions": resources.sessions, "paths": scheduler.paths_total, "flows": scheduler.flows_total},
            "run_mode": run_mode, "ready": status.ready, "management_ready": node.management_ready,
            "address_forwarding_ready": node.address_forwarding_ready,
            "business_materialized": status.platform.business_materialized,
            "management": status.management, "dht": dht, "peers": peers,
            "issues": issues,
        });
        if options.verbose {
            summary["details"] =
                json!({"paths": scheduler.paths, "resources": resources, "bridge": view.bridge, "mesh": view.mesh});
        }
        println!("{summary}");
        return Ok(());
    }
    println!(
        "实例  {}  成员 {}  网络 {}",
        instance.as_deref().unwrap_or("未知（指定控制入口）"),
        view.alias,
        bee_core::encoding::hex(&node.network_id)
    );
    println!(
        "业务地址  IPv4 {}  IPv6 {}",
        node.ipv4.map_or_else(|| "无".into(), |ip| ip.to_string()),
        node.ipv6.map_or_else(|| "无".into(), |ip| ip.to_string())
    );
    println!(
        "运行模式  {}  传输策略 {}",
        run_mode.unwrap_or("未知（节点未报告）"),
        view.policy
    );
    if status.mode.is_none() {
        println!("数据面  {mode}");
    }
    println!(
        "节点  {}  治理 {}  地址转发 {}  业务物化 {}",
        readiness(status.ready),
        readiness(Some(node.management_ready)),
        readiness(Some(node.address_forwarding_ready)),
        readiness(status.platform.business_materialized)
    );
    if let Some(management) = &status.management {
        println!(
            "管理面  {}  状态 {:?}",
            readiness(Some(management.ready)),
            management.condition
        );
    }
    println!("DHT  {}", describe_dht(dht));
    println!(
        "当前连接  会话 {}  路径 {}  流 {}",
        resources.sessions, scheduler.paths_total, scheduler.flows_total
    );
    if peers.is_empty() {
        println!("对端  未报告对端路径，原因未知");
    }
    for peer in peers {
        println!(
            "对端 {}  活动路径 {}  {}",
            bee_core::encoding::hex(&peer.peer),
            peer.active_paths,
            crate::inspect::member_diagnostic(peer)
        );
    }
    if !issues.is_empty() {
        println!("异常  {}", issues.join("；"));
    }
    if options.verbose {
        for path in &scheduler.paths {
            println!(
                "路径 {}  {}  经 {} 至 {}  {} → {}",
                bee_core::encoding::hex(&path.path),
                path.kind,
                bee_core::encoding::hex(&path.next_hop),
                bee_core::encoding::hex(&path.peer),
                path.local,
                path.remote
            );
        }
        if scheduler.paths.len() < scheduler.paths_total {
            println!("路径列表已截断，仅显示 {} 条", scheduler.paths.len());
        }
        if let Some(bridge) = &view.bridge {
            println!(
                "网桥  累计发送 {}  当前排队 {}  保留 {} 字节",
                bridge.sent, bridge.queued_packets, bridge.queued_retained_bytes
            );
        }
        println!(
            "当前握手 {}  待处理 {}  保留报文 {} 字节",
            resources.handshakes, resources.pending, resources.retained_packet_bytes
        );
    }
    Ok(())
}
