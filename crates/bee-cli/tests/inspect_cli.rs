//! `show`/`stats` 的输出契约：只用假的本地控制服务，不需要 daemon、网络、root 或 TUN。
#![recursion_limit = "512"]
#![cfg(target_os = "linux")]

mod common;

use bee_node::telemetry::{
    BOUNDS_US, CLAIM_STATES, Counter, DropReason, Gauge, HistogramKind, LookupSize, MappingFailure,
};
use common::{OwnedDir, bee_command, cli, set_mode};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::net::UnixListener,
    path::{Path, PathBuf},
    process::Output,
    thread::JoinHandle,
    time::{Duration, Instant},
};

/// 64 个十六进制字符的节点标识，与真实身份同宽。
fn node(byte: u8) -> String {
    bee_core::encoding::hex(&[byte; 32])
}

/// 32 个十六进制字符的路径标识，与真实路径同宽。
fn path_id(byte: u8) -> String {
    bee_core::encoding::hex(&[byte; 16])
}

fn short_node(byte: u8) -> String {
    format!("{0:02x}{0:02x}{0:02x}{0:02x}…{0:02x}{0:02x}{0:02x}{0:02x}", byte)
}

/// 四个传输槽按 udp4/udp6/tcp4/tcp6 排列。
fn transports(sent: u64) -> Value {
    json!([
        {"tx_frames": sent, "tx_bytes": sent * 100, "rx_frames": sent, "rx_bytes": sent * 90},
        {"tx_frames": 0, "tx_bytes": 0, "rx_frames": 0, "rx_bytes": 0},
        {"tx_frames": 0, "tx_bytes": 0, "rx_frames": 0, "rx_bytes": 0},
        {"tx_frames": 0, "tx_bytes": 0, "rx_frames": 0, "rx_bytes": 0},
    ])
}

fn metrics(tx_frames: u64, via_relay: bool, rtt_us: Option<u64>) -> Value {
    // 先算成局部变量：json! 里不写 if 表达式，也不重复使用同一个值。
    let (probe_sent, probe_received) = if rtt_us.is_some() { (2, 2) } else { (1, 0) };
    let per_transport = transports(u64::from(tx_frames > 0));
    json!({
        "generation": 1,
        "udp_sent_frames": tx_frames,
        "udp_sent_bytes": tx_frames * 100,
        "tcp_enqueued_frames": 0,
        "tcp_enqueued_bytes": 0,
        "tcp_written_bytes": 0,
        "tcp_sent_frames": 0,
        "rx_verified_frames": tx_frames,
        "rx_verified_bytes": tx_frames * 90,
        "probe_sent": probe_sent,
        "probe_received": probe_received,
        "queued_frames": 0,
        "queued_bytes": 0,
        "transports": per_transport,
        "rtt_us": rtt_us,
        "loss_ppm": rtt_us.map(|_| 0),
        "via_relay": via_relay,
        "first_tx_ms": 10,
        "last_tx_ms": 20,
        "last_rx_ms": 21,
    })
}

/// 一份 `status` 响应：一个直连对端、一个经下一跳中继的对端。
///
/// 形状与 daemon 的真实 `status` 回执一致：`policy` 是 daemon 自己报告的 `direct`／`file`，
/// 与 `ready` 事件里同名字段同源。这里的假服务只是把那份回执照原样给出来。
fn connectivity() -> Value {
    json!({
        "dht": {"enabled": false, "feature_available": false},
        "mapping": null,
        "mapping_samples": [],
        "punch": [],
        "punch_announcement_rejections": [],
        "direct_probe_events": [],
        "stun": []
    })
}

fn topology() -> Value {
    json!({
        "autonomy": null,
        "recent_node_gossip": [],
        "local_node_gossip": {"sequence": null, "pending": [], "peers": []},
        "nodes": [],
        "links": [],
        "routes": [],
        "routing": null
    })
}

/// 一份 `status` 响应：一个直连对端、一个经下一跳中继的对端。
fn status(monotonic: u64, policy: &'static str) -> Value {
    let direct_peer = node(0xa1);
    let relay_peer = node(0xb2);
    let next_hop = node(0xc3);
    let direct_path = path_id(0x10);
    let relay_path = path_id(0x20);
    let zero_resources = json!({
        "handshakes": 0, "sessions": 0, "hop_epochs": 0, "paths": 0, "labels": 0,
        "pending": 0, "reassembly_groups": 0, "reassembly_reserved_bytes": 0,
        "retained_packet_bytes": 0, "path_metrics": 0
    });
    let empty_queue = || {
        json!({
            "pending": 0, "sent": 0, "total_wait_ms": 0, "max_wait_ms": 0,
            "full": 0, "invalidated": 0, "send_failed": 0
        })
    };
    json!({
        "alias": "bee",
        "policy": policy,
        "governance_dns": null,
        "transport": null,
        "kernel_dataplane": null,
        "multicast": null,
        "members": 3,
        "peers": [],
        "bridge": {
            "reads": 4, "writes": 5, "no_tun": 0, "dropped": 0,
            "membership_controls": 0, "membership_accepted": 0, "membership_rejected": 0,
            "membership_transitions": 0, "membership_authorized": 0, "membership_denied": 0,
            "membership_last_rejection": null, "membership_last_denial": null,
            "sent": 6, "queued": 0, "queued_packets": 0, "queued_retained_bytes": 0,
            "queue_peak_bytes": 0, "paced": 0, "path_wait": empty_queue(),
            "path_wait_expired": 0, "aggregate_queue": empty_queue(),
            "discovery_queue": empty_queue(), "relation_queue": empty_queue(),
            "discovery_queue_expired": 0, "relation_queue_expired": 0
        },
        "mesh": {
            "sent_data": 7, "delivered": 8, "wire_sent_data": 9, "dropped": 0,
            "drop_reasons": {"MTU_TOO_SMALL": 2, "IO_ERROR": 11},
            "reassembly_expired": 0, "reassembly_evicted": 0,
            "udp_sent_frames": 1, "tcp_sent_frames": 0,
            "tcp_sent_frames_semantics": "legacy_enqueued_frames",
            "tcp_received_frames": 0, "control_errors": 0,
            "stun_requests": 0, "stun_replies": 0, "stun_rejected": 0
        },
        "capability": {"native": true, "closed": false},
        "scheduler": {
            "mode": "mesh", "policy_generation": 1, "policy_state": "advisory",
            "blocked_peers": [], "fallback_count": 0, "bind_stale": false,
            "aggregate": null, "aggregate_queue": [],
            "paths_total": 2, "path_report_limit": 64,
            "flows_total": 1, "flow_report_limit": 128, "flows": [],
            "paths": [
                {
                    "path": direct_path, "peer": direct_peer, "epoch": path_id(0x30),
                    "next_hop": direct_peer, "kind": "Udp4", "label": 1, "generation": 1,
                    "socket": 0, "local": "127.0.0.1:40000",
                    "remote": "127.0.0.1:40001", "expires_at_ms": monotonic + 12_000,
                    "dev": null, "rule_origin": null, "route_constraint": null,
                    "family_constraint": "any", "outer_family": "ipv4", "fallback_reason": null
                },
                {
                    "path": relay_path, "peer": relay_peer, "epoch": path_id(0x31),
                    "next_hop": next_hop, "kind": "Udp4", "label": 2, "generation": 1,
                    "socket": 0, "local": "127.0.0.1:40000",
                    "remote": "127.0.0.1:40002", "expires_at_ms": monotonic + 30_000,
                    "dev": null, "rule_origin": null, "route_constraint": null,
                    "family_constraint": "any", "outer_family": "ipv4", "fallback_reason": null
                }
            ],
        },
        "path_metrics_transport_order": ["udp4", "udp6", "tcp4", "tcp6"],
        "path_metrics": [
            {"path": direct_path, "metrics": metrics(3, false, Some(1_500))},
            {"path": relay_path, "metrics": metrics(2, true, None)},
        ],
        "path_metrics_total": 2,
        "path_metrics_report_limit": 64,
        "path_quality_source": "host_confirmed_application_probe",
        "diagnostics": {
            "bind": ["127.0.0.1:40000"],
            "bootstrap_observations": [],
            "tcp_carriers": 0,
            "reachable": [
                {"peer": direct_peer, "active_paths": 1, "helper": null, "punch_stage":"direct", "punch_reason":"none", "authentication":"authenticated", "business_next_hops":[direct_peer], "path_reason":"direct_flow_binding"},
                {"peer": relay_peer, "active_paths": 1, "helper": direct_peer, "punch_stage":"probing", "punch_reason":"none", "authentication":"not_started", "business_next_hops":[node(0xc3)], "path_reason":"direct_unavailable"},
            ],
            "neighbors": [
                {
                    "peer": direct_peer,
                    "configured": ["127.0.0.1:40001"],
                    "live_endpoints": ["127.0.0.1:40001"],
                    "probes": [],
                    "pmtu": [],
                    "hop_epoch_installed": true,
                    "live_validated_tuples": 1,
                },
            ],
            "resources": zero_resources,
        },
        "connectivity": connectivity(),
        "topology": topology(),
    })
}

fn counter_names() -> Vec<&'static str> {
    Counter::ALL.iter().map(|counter| counter.name()).collect()
}

fn statistics(monotonic: u64, event_time: u64, names: &[&str]) -> Value {
    let counters = (0..Counter::COUNT as u64).collect::<Vec<_>>();
    let gauges = (0..Gauge::COUNT as u64).collect::<Vec<_>>();
    let drops = (0..DropReason::COUNT as u64).collect::<Vec<_>>();
    let mapping_failures = (0..MappingFailure::COUNT as u64).collect::<Vec<_>>();
    let lookup_results = (0..LookupSize::COUNT as u64).collect::<Vec<_>>();
    let buckets = (0..BOUNDS_US.len() + 1).map(|_| 0u64).collect::<Vec<_>>();
    let histograms = (0..HistogramKind::COUNT)
        .map(|_| json!({"buckets": buckets, "count": 0, "sum_us": 0}))
        .collect::<Vec<_>>();
    json!({
        "mode": "basic",
        "snapshot": {
            "enabled": true,
            "event_time": event_time,
            "monotonic_ms": monotonic,
            "counters": counters,
            "gauges": gauges,
            "drops": drops,
            "mapping_failures": mapping_failures,
            "lookup_results": lookup_results,
            "claims": [0, 0, 0, 0, 0, 0, 0, 0],
            "histograms": histograms,
            "transports": [
                {"tx_packets": 1, "tx_bytes": 100, "rx_packets": 1, "rx_bytes": 90},
                {"tx_packets": 0, "tx_bytes": 0, "rx_packets": 0, "rx_bytes": 0},
                {"tx_packets": 0, "tx_bytes": 0, "rx_packets": 0, "rx_bytes": 0},
                {"tx_packets": 0, "tx_bytes": 0, "rx_packets": 0, "rx_bytes": 0},
            ],
        },
        "counter_names": names,
        "gauge_names": Gauge::ALL.iter().map(|gauge| gauge.name()).collect::<Vec<_>>(),
        "drop_reasons": DropReason::ALL.iter().map(|reason| reason.name()).collect::<Vec<_>>(),
        "mapping_failure_reasons": MappingFailure::ALL.iter().map(|reason| reason.name()).collect::<Vec<_>>(),
        "lookup_size_buckets": LookupSize::ALL.iter().map(|bucket| bucket.name()).collect::<Vec<_>>(),
        "claim_states": CLAIM_STATES,
        "histogram_names": HistogramKind::ALL.iter().map(|kind| kind.name()).collect::<Vec<_>>(),
        "histogram_bounds_us": BOUNDS_US,
        "transport_order": ["udp4", "udp6", "tcp4", "tcp6"],
        "relay_punch_events": []
    })
}

const TRANSPORTS: [&str; 4] = ["udp4", "udp6", "tcp4", "tcp6"];

fn line(value: &Value) -> String {
    format!("{}\n", json!({"v": 1, "id": "bee-cli", "result": value}))
}

fn error_line(code: &str, reason: &str) -> String {
    format!(
        "{}\n",
        json!({
            "v": 1,
            "id": "bee-cli",
            "error": {
                "code": code,
                "reason": reason,
                "message": reason,
                "retryable": false,
            },
        })
    )
}
/// 测试自有的本地控制 socket：按顺序回放给定的行，无需 daemon 或 TUN。
struct FakeControl {
    _directory: OwnedDir,
    socket: PathBuf,
}

impl FakeControl {
    fn new() -> Self {
        // Keep room for the socket basename even when TMPDIR is a nested worktree.
        let directory = OwnedDir::new("bee");
        let socket = directory.path().join("control.sock");
        Self {
            _directory: directory,
            socket,
        }
    }

    fn socket(&self) -> &Path {
        &self.socket
    }

    /// 依次接受连接并各回一个响应帧。
    fn serve(&self, replies: Vec<String>) -> JoinHandle<Vec<String>> {
        let _ = fs::remove_file(&self.socket);
        let listener = UnixListener::bind(&self.socket).unwrap();
        set_mode(&self.socket, 0o600);
        listener.set_nonblocking(true).unwrap();
        std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut requests = Vec::new();
            for reply in replies {
                loop {
                    if Instant::now() >= deadline {
                        return requests;
                    }
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                            let request = common::control::read_request(&mut stream).unwrap();
                            let envelope: Value = serde_json::from_str(&reply).unwrap();
                            common::control::write_response(&mut stream, &request.method, &envelope).unwrap();
                            requests.push(request.method);
                            break;
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => return requests,
                    }
                }
            }
            requests
        })
    }
}

fn show(socket: &Path) -> Output {
    bee_command()
        .args(["member", "show"])
        .arg("--socket")
        .arg(socket)
        .output()
        .unwrap()
}

fn stats(socket: &Path, json: bool) -> Output {
    let mut command = bee_command();
    command.args(["member", "stats"]);
    if json {
        command.arg("--json");
    }
    command.arg("--socket").arg(socket).output().unwrap()
}

/// `stats --json` 的 stdout 必须正好是一行可解析 JSON。
fn single_json(output: &Output) -> Value {
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    assert!(stdout.ends_with('\n'), "{stdout}");
    // 恰好一行：成功时 stdout 里没有别的人类文本。
    assert_eq!(stdout.matches('\n').count(), 1, "{stdout}");
    serde_json::from_str(stdout).unwrap_or_else(|error| panic!("{error}: {stdout}"))
}

#[test]
fn stats_json_is_one_stable_document() {
    let control = FakeControl::new();
    let names = counter_names();
    let server = control.serve(vec![
        line(&status(5_000, "direct")),
        line(&statistics(5_000, 1_700_000_000, &names)),
    ]);
    let document = single_json(&stats(control.socket(), true));
    assert_eq!(document["schema"], "bee.stats.v1");
    assert_eq!(document["reset_on"], "process_restart");
    assert_eq!(document["scope"], "process_lifetime");
    // 策略名原样来自 daemon：`direct` 与 `present` 是两件事，不互相推断。
    assert_eq!(document["native"]["policy"], "direct");
    // 单位表用相对字段名，值与文档里的 `expires_in_ms` 一致。
    let units = document["units"].as_object().expect("units object");
    assert_eq!(units.len(), 5);
    assert_eq!(
        document["units"]["expires_in_ms"],
        "milliseconds_relative_to_monotonic_ms"
    );
    assert!(document["units"].get("expires_at_ms").is_none(), "{units:?}");
    // 时间来自 daemon 的快照，不是本地时钟。
    assert_eq!(document["event_time"].as_u64(), Some(1_700_000_000));
    assert_eq!(document["monotonic_ms"].as_u64(), Some(5_000));
    // 计数与名称一一对应，长度等于假服务给出的名称数。
    let counters = document["counters"].as_array().expect("counters array");
    assert_eq!(counters.len(), names.len());
    for (index, (counter, name)) in counters.iter().zip(names).enumerate() {
        // 名称来自 counter_names，值来自同下标的 counters 槽。
        assert_eq!(counter["name"], name);
        assert_eq!(counter["value"].as_u64(), Some(index as u64));
    }
    let paths = document["paths"].as_array().expect("paths array");
    assert_eq!(paths.len(), 2);
    // `direct` 只由 next_hop 与 peer 是否相同决定。
    let direct = paths[0]["direct"].as_bool().unwrap();
    assert_eq!(direct, paths[0]["next_hop"] == paths[0]["peer"]);
    assert!(direct);
    assert_eq!(paths[0]["kind"], "udp4");
    // 剩余租期用 daemon 自己的单调刻度相减：17_000 - 5_000。
    assert_eq!(paths[0]["expires_in_ms"].as_i64(), Some(12_000));
    assert_eq!(paths[0]["rtt_us"].as_u64(), Some(1_500));
    assert_eq!(paths[0]["observed"], "direct");
    assert_eq!(paths[0]["transports"]["udp4"]["tx_frames"].as_u64(), Some(1));
    assert!(!paths[1]["direct"].as_bool().unwrap());
    assert_eq!(paths[1]["observed"], "relay");
    // 没有探针样本时是 null，不是 0。
    assert!(paths[1]["rtt_us"].is_null(), "{paths:?}");
    for transport in TRANSPORTS {
        assert!(paths[0]["transports"].get(transport).is_some(), "{transport} missing");
        assert!(
            document["transports"].get(transport).is_some(),
            "{transport} missing in totals"
        );
    }
    // 四个传输槽都在，键名与顺序来自固定的结构体声明。
    let totals = document["transports"].as_object().expect("transports object");
    assert_eq!(totals.len(), TRANSPORTS.len());
    let members = document["members_detail"].as_array().expect("members");
    assert_eq!(members.len(), 2);
    assert!(matches!(
        members[0]["route"].as_str(),
        Some("direct" | "relay" | "none")
    ));
    assert_eq!(members[0]["route"], "direct");
    assert!(members[0]["hop_epoch_installed"].as_bool().unwrap());
    assert_eq!(members[0]["validated_tuples"].as_u64(), Some(1));
    assert_eq!(members[1]["route"], "relay");
    // 第二个对端不是本端邻居：邻居事实整体省略，不补成 false/0。
    assert!(members[1].get("hop_epoch_installed").is_none(), "{members:?}");
    assert!(members[1].get("validated_tuples").is_none(), "{members:?}");
    assert_eq!(document["scheduler"]["direct_paths"].as_u64(), Some(1));
    assert_eq!(document["scheduler"]["relay_paths"].as_u64(), Some(1));
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 2);
}

/// `show`／`stats` 把 daemon 报告的 `file` 策略原样呈现，而不是推断或回落到“未知”。
///
/// 两个子命令读同一份 `status` 回执，因此两者的策略名必须与 daemon 自己说的一致。
#[test]
fn show_and_stats_name_the_policy_file_the_daemon_reports() {
    let control = FakeControl::new();
    let server = control.serve(vec![
        line(&status(5_000, "file")),
        line(&statistics(5_000, 1_700_000_000, &counter_names())),
    ]);
    let shown = show(control.socket());
    assert_eq!(shown.status.code(), Some(0), "{shown:?}");
    assert!(shown.stderr.is_empty(), "{shown:?}");
    server.join().unwrap();
    let text = String::from_utf8_lossy(&shown.stdout).into_owned();
    assert!(text.contains("  传输策略  file（按主机和端点白名单）\n"), "{text}");
    // 文本视图不把 `file` 退化成未知。
    assert!(!text.contains("传输策略  未知"), "{text}");

    let server = control.serve(vec![
        line(&status(5_000, "file")),
        line(&statistics(5_000, 1_700_000_000, &counter_names())),
    ]);
    let document = single_json(&stats(control.socket(), true));
    assert_eq!(document["native"]["policy"], "file");
    server.join().unwrap();
}

#[test]
fn show_summarizes_observations_without_inventing_routes() {
    let control = FakeControl::new();
    let mut current = status(5_000, "direct");
    current["scheduler"]["paths"][1]["peer"] = json!(node(0xa1));
    current["diagnostics"]["reachable"][0]["active_paths"] = json!(2);
    current["diagnostics"]["reachable"][1]["active_paths"] = json!(0);
    current["scheduler"]["paths_total"] = json!(3);
    current["peers"] = json!([{ "node": node(0xc3), "name": "relay\nname" }]);
    current["path_metrics"].as_array_mut().unwrap().remove(1);
    current["diagnostics"]["neighbors"][0]["probes"] = json!([
        {"address":"127.0.0.1:40001","socket":0,"transport":"udp",
         "metrics":{"probe_sent":2,"probe_received":2,"rtt_us":2200,"loss_ppm":0}},
        {"address":"127.0.0.1:40001","socket":1,"transport":"udp",
         "metrics":{"probe_sent":2,"probe_received":2,"rtt_us":9999,"loss_ppm":0}}
    ]);
    current["diagnostics"]["reachable"]
        .as_array_mut()
        .unwrap()
        .push(json!({"peer":node(0xd4),"active_paths":1,"helper":null,"punch_stage":"idle","punch_reason":"no_announcement","authentication":"not_started","business_next_hops":[],"path_reason":"relay_ready_unbound"}));
    current["connectivity"] = json!({
        "dht": {
            "enabled": true, "read_only": false, "cleanup_pending": false, "partial": true,
            "ipv4": {"state":"running","source":"127.0.0.1:40000","local":"127.0.0.1:9001",
                "generation":1,"sequence":2,"hints_count":0,"querying":false},
            "ipv6": {"state":"resolution_failed","source":"[::1]:40000","generation":1,
                "retry_ms":5000,"sequence":0,"hints_count":0,"querying":false,"error":"DHT_BOOTSTRAP_UNRESOLVED",
                "announce_error":"DHT_PUT_FAILED"},
            "announce_enabled": true, "sequence": null, "generation": null,
            "hints_count": 0, "last_error": "DISCOVERY_LOOKUP_EMPTY",
            "last_announce_error": "DHT_PUT_FAILED"
        },
        "mapping": {
            "socket": 0, "local": "192.168.2.5:47818",
            "external": "198.51.100.1:47818", "generation": 1,
            "observed_at": 0, "expires_at": 60_000, "public_reachability_proven": false
        },
        "mapping_samples": [],
        "stun": [
            {"socket":0,"generation":1,"local":"127.0.0.1:40000","server":"192.0.2.1:3478",
             "external":"198.51.100.1:47818","observed_at":0,"expires_at":60_000},
            {"socket":0,"generation":1,"local":"127.0.0.1:40000","server":"192.0.2.1:3478",
             "external":"198.51.100.1:47818","observed_at":0,"expires_at":60_000},
            {"socket":1,"generation":1,"local":"127.0.0.1:40000","server":"192.0.2.1:3478",
             "external":"198.51.100.1:47819","observed_at":0,"expires_at":60_000}
        ],
        "punch": [
            {"peer": vec![0u8;32], "generation":1, "transaction": vec![0u8;16],
             "announcement": null,
             "candidates":[{"address":"127.0.0.1:40000","socket":0,"generation":1,"proved":false}],
             "state":"direct", "reason":"", "sent":0, "received":0, "deadline_ms":0},
            {"peer": vec![0u8;32], "generation":1, "transaction": vec![0u8;16],
             "announcement": null,
             "candidates":[{"address":"127.0.0.1:40001","socket":0,"generation":1,"proved":true}],
             "state":"authenticating", "reason":"", "sent":0, "received":0, "deadline_ms":0}
        ],
        "punch_announcement_rejections": [],
        "direct_probe_events": []
    });
    let server = control.serve(vec![line(&current), line(&statistics(1000, 0, &[]))]);
    let result = show(&control.socket);
    assert!(result.status.success());
    assert_eq!(server.join().unwrap().len(), 2);
    let text = String::from_utf8(result.stdout).unwrap();
    let mut peers = text.split("\n对端  ").skip(1);
    let both = peers.next().unwrap();
    assert!(both.contains("  已安装路由  直连\n"), "{text}");
    assert!(
        both.contains(&format!(
            "  已安装路由  经 relay\\nname ({}) 转发（本地成员配置名）\n",
            short_node(0xc3)
        )),
        "{text}"
    );
    assert!(
        both.contains("首跳邻居探测  往返时间(μs)=2200（邻居探测，非端到端）"),
        "{text}"
    );
    assert!(both.contains("首跳邻居探测  无匹配样本"), "{text}");
    assert!(!both.contains("首跳邻居探测  往返时间(μs)=9999"), "{text}");
    assert!(both.contains("  观测流量  无路径计数记录\n"), "{text}");
    assert!(
        both.contains("  应用探测  往返时间(μs)=未知 丢包率(ppm)=未知\n"),
        "{text}"
    );
    assert!(peers.next().unwrap().contains("  已安装路径  无已报告明细\n"), "{text}");
    assert!(peers.next().unwrap().contains("  已安装路径  未报告明细\n"), "{text}");
    assert!(text.contains(
        "DHT  已启用 候选=0 查询错误=DISCOVERY_LOOKUP_EMPTY 公告=已启用 公告错误=DHT_PUT_FAILED 部分可用=是"
    ));
    assert!(text.contains("IPv4  状态=running 来源=127.0.0.1:40000 监听=127.0.0.1:9001"));
    assert!(text.contains("IPv6  状态=resolution_failed 来源=[::1]:40000 监听=- 代次=1 重试(ms)=5000"));
    assert!(text.contains("查询错误=DHT_BOOTSTRAP_UNRESOLVED"));
    assert!(text.contains("端口映射  192.168.2.5:47818 -> 198.51.100.1:47818（网关报告）"));
    assert_eq!(text.matches("STUN  套接字=0 外部地址=198.51.100.1:47818").count(), 1);
    assert!(text.contains("STUN  套接字=1 外部地址=198.51.100.1:47819"));
    assert!(text.contains("打洞  轮数=2 已验证轮数=1"));

    let server = control.serve(vec![line(&current)]);
    let selected = bee_command()
        .args(["member", "show", &node(0), "--socket"])
        .arg(control.socket())
        .output()
        .unwrap();
    assert!(selected.status.success(), "{selected:?}");
    let selected = String::from_utf8(selected.stdout).unwrap();
    assert!(selected.contains("候选  127.0.0.1:40001"), "{selected}");
    assert!(selected.contains("发送=0 收到=0"), "{selected}");
    assert!(!selected.contains("[0, 0, 0"), "{selected}");
    assert_eq!(server.join().unwrap().len(), 1);

    let server = control.serve(vec![line(&current)]);
    let selected = bee_command()
        .args(["member", "show", &node(0), "--json", "--socket"])
        .arg(control.socket())
        .output()
        .unwrap();
    let document = single_json(&selected);
    assert_eq!(document["event"], "member");
    assert_eq!(document["node"], node(0));
    assert_eq!(document["punch"].as_array().unwrap().len(), 2);
    assert_eq!(server.join().unwrap().len(), 1);
}

#[test]
fn show_reports_unified_peering_relation_status() {
    let control = FakeControl::new();
    let mut current = status(5_000, "direct");
    current["bridge"]["path_wait"] = json!({
        "pending":1,"sent":2,"total_wait_ms":1270,"max_wait_ms":900,
        "full":4,"invalidated":3,"send_failed":1
    });
    current["bridge"]["path_wait_expired"] = json!(2);
    current["bridge"]["discovery_queue"]["pending"] = json!(3);
    current["bridge"]["relation_queue"]["pending"] = json!(4);
    current["bridge"]["queued_packets"] = json!(8);
    current["mesh"]["reassembly_expired"] = json!(2);
    current["mesh"]["reassembly_evicted"] = json!(3);
    let purpose = json!({"approved":true,"state":"approved","reason":null,"version":1,"expires":7000,"rules":0});
    current["peering"] = json!({"configured":true,"relations":[{
        "relation":"44".repeat(32),"remote_network":"07".repeat(6),"remote_root":node(0x22),
        "generation":1,"active":true,"expires":7000,
        "discovery":purpose,"access":purpose,"relay":purpose,"resources":purpose,
        "dht":{"configured_mode":"announce","local_mode":"announce","effective_mode":"announce",
            "partial":true,"fixed_endpoints":1,"dht_candidates":2,"service_candidates":1,"confirmed_candidates":1,
            "ipv4":{"socket":0,"state":"ready","source":"127.0.0.1","local":"127.0.0.1:9001",
                "effective_mode":"announce","bootstrap_ready":true,"has_announce_proof":true,
                "last_lookup_age_ms":1500,"lookup_results":2,"announce_renewals":1},
            "ipv6":{"socket":1,"state":"retrying","effective_mode":"lookup","bootstrap_ready":false,
                "has_announce_proof":false,"last_lookup_error":"DHT_BOOTSTRAP","retry_in_ms":5000,
                "lookup_results":0,"announce_renewals":0}},
        "member_sessions":2,"relation_sessions":1,"privacy_member_sessions":1,
        "forward_routes":1,"ready_paths":1,"active_flows":1,"remote_members":2,
        "peer_candidates":1,"has_directory":true,"local_member_credential":true,
        "peer_access_credentials":1,"selected_path":true,"forwarded_frames":13,
        "forwarded_bytes":1300,"missing":[]
    }]});
    let server = control.serve(vec![
        line(&current),
        line(&statistics(5_000, 1_700_000_000, &counter_names())),
    ]);
    let output = show(control.socket());
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains(&format!("跨网关系  {} 活跃=是 已选路径=是", "44".repeat(32))));
    assert!(text.contains("用途  发现=approved 访问=approved 中继=approved 资源=approved"));
    assert!(text.contains("材料  本网成员凭据=是 对端访问凭据=1 目录=是 远端成员=2 候选=1"));
    assert!(text.contains(
        "DHT  配置=announce 本地=announce 生效=announce 固定入口=1 DHT候选=2 已确认=1 服务候选=1 部分可用=是"
    ));
    assert!(text.contains("IPv4  状态=ready 生效=announce 绑定=0 来源=127.0.0.1 监听=127.0.0.1:9001 公告证明=是"));
    assert!(text.contains("IPv6  状态=retrying 生效=lookup 绑定=1"));
    assert!(text.contains("重试(ms)=5000 查询错误=DHT_BOOTSTRAP"));
    assert!(text.contains("路径  关系会话=1 隐私会话=1 转发路由=1 就绪路径=1 活跃流=1"));
    assert!(
        text.contains("路径等待  等待=1 已发送=2 平均等待(ms)=635 最长等待(ms)=900 队列满=4 失效=3 发送失败=1 过期=2")
    );
    assert!(text.contains("发现队列  等待=3"));
    assert!(text.contains("关系队列  等待=4"));
    assert!(text.contains("分片重组  过期=2 淘汰=3"));
    assert_eq!(server.join().unwrap().len(), 2);
}

#[test]
fn show_prints_one_block_per_peer_without_secrets() {
    let control = FakeControl::new();
    let mut current = status(5_000, "direct");
    current["scheduler"]["paths"][0]["dev"] = json!("eth0");
    current["kernel_endpoint"] =
        json!({"enabled":true,"requested":"auto","active":true,"fallback_reason":null,"active_paths":2});
    current["kernel_relay"] =
        json!({"enabled":false,"active":false,"requested":null,"fallback_reason":null,"active_paths":null});
    current["kernel_dataplane"] = json!({"mode":"endpoint","active":false,"active_endpoints":0,"counters":{}});
    current["path_metrics"][1]["metrics"]["rx_verified_frames"] = json!(0);
    current["path_metrics"][1]["metrics"]["rx_verified_bytes"] = json!(0);
    current["peers"] = json!([
        { "node": node(0xa1), "name": "work" },
        { "node": node(0xb2), "name": null },
        { "node": node(0xc3), "name": null }
    ]);
    current["governance_dns"] = json!({"domain":"example.bee", "members":[
        {"node":node(0xa1),"name":"governed"},
        {"node":node(0xb2),"name":"remote"},
        {"node":node(0xc3),"name":"relay"}
    ]});
    let server = control.serve(vec![
        line(&current),
        line(&statistics(5_000, 1_700_000_000, &counter_names())),
    ]);
    let output = show(control.socket());
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(text.contains("Bee 成员状态"), "{text}");
    assert!(
        text.contains("数据面  角色=端点 偏好=自动 后端=内核 绑定=未确认"),
        "{text}"
    );
    assert!(text.contains("  组网转发  发送数据=7 已交付=8 丢弃=0"), "{text}");
    assert!(text.contains("  分片重组  过期=0 淘汰=0"), "{text}");
    assert!(text.contains("  MTU  帧空间不足=2"), "{text}");
    // 每个对端一个块：假服务只给了两个 reachable 成员。
    assert_eq!(text.matches("\n对端  ").count(), 2, "{text}");
    let direct_block = format!(
        "对端  governed ({})\n  名称来源  治理 DNS\n  本地配置名  work\n",
        short_node(0xa1)
    );
    let relay_block = format!("对端  remote ({})\n  名称来源  治理 DNS\n", short_node(0xb2));
    assert!(text.contains(&direct_block), "{text}");
    assert!(text.contains(&relay_block), "{text}");
    assert!(text.contains("  已安装路由  直连\n"), "{text}");
    assert!(text.contains("  传输策略  direct（无主机白名单"), "{text}");
    assert!(text.contains("  治理 DNS 域  example.bee\n"), "{text}");
    assert!(
        text.contains(&format!(
            "  已安装路由  经 relay ({}) 转发（治理 DNS 名）\n",
            short_node(0xc3)
        )),
        "{text}"
    );
    assert!(text.contains("  配置地址  127.0.0.1:40001\n"), "{text}");
    assert!(text.contains("  已验证邻居端点  127.0.0.1:40001\n"), "{text}");
    assert!(text.contains("  已安装逐跳密钥  是\n"), "{text}");
    assert!(
        text.contains("本地=127.0.0.1:40000 网卡=eth0 下一跳端点=127.0.0.1:40001"),
        "{text}"
    );
    assert!(
        text.contains("本地=127.0.0.1:40000 下一跳端点=127.0.0.1:40002"),
        "{text}"
    );
    assert!(text.contains(" 12 秒后过期"), "{text}");
    assert!(
        text.contains("  本路径 DATA  发送帧=1 发送字节=100 接收帧=3 接收字节=270"),
        "{text}"
    );
    assert!(
        text.contains("  本路径 DATA  发送帧=1 发送字节=100 接收帧=0 接收字节=0"),
        "{text}"
    );
    assert!(text.contains("  观测流量（累计）  直连\n"), "{text}");
    assert!(text.contains("  观测流量（累计）  中继\n"), "{text}");
    // 没有探针样本时写未知，绝不给假值。
    assert!(
        text.contains("  应用探测  往返时间(μs)=未知 丢包率(ppm)=未知"),
        "{text}"
    );
    // 输出只有可观测字段，不含票据、cookie 或身份文件路径。
    assert!(!text.contains("ticket"), "{text}");
    assert!(!text.contains("identity_file"), "{text}");
    assert!(!text.contains("session_key"), "{text}");
    assert_eq!(server.join().unwrap().len(), 2);
    let server = control.serve(vec![line(&current)]);
    let output = bee_command()
        .args(["member", "show", "--json", "--socket"])
        .arg(control.socket())
        .output()
        .unwrap();
    let shown = single_json(&output);
    let mut expected = current;
    expected
        .as_object_mut()
        .unwrap()
        .insert("event".to_owned(), json!("status"));
    assert_eq!(shown, expected);
    assert_eq!(server.join().unwrap().len(), 1);
    for dev in [Value::Null, json!("")] {
        let mut current = status(5_000, "direct");
        current["scheduler"]["paths"][0]["dev"] = dev;
        let server = control.serve(vec![line(&current), line(&statistics(5_000, 0, &[]))]);
        let output = show(control.socket());
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(!text.contains(" 网卡="), "{text}");
        assert_eq!(server.join().unwrap().len(), 2);
    }
}

#[test]
fn show_omits_mtu_when_counter_is_zero_or_missing() {
    for drop_reasons in [json!({"MTU_TOO_SMALL": 0, "IO_ERROR": 11}), json!({"IO_ERROR": 11})] {
        let control = FakeControl::new();
        let mut current = status(5_000, "direct");
        current["mesh"]["drop_reasons"] = drop_reasons;
        let server = control.serve(vec![line(&current), line(&statistics(5_000, 0, &[]))]);
        let output = show(control.socket());
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(!text.contains("  MTU  帧空间不足="), "{text}");
        server.join().unwrap();
    }
}

#[test]
fn both_commands_report_a_missing_socket_as_a_local_failure() {
    let control = FakeControl::new();
    let absent = control.socket();

    let shown = show(absent);
    assert_eq!(shown.status.code(), Some(1), "{shown:?}");
    assert!(shown.stdout.is_empty(), "{shown:?}");
    let stderr = String::from_utf8_lossy(&shown.stderr).into_owned();
    assert!(stderr.starts_with("SHOW_FAILED: "), "{stderr}");
    assert!(stderr.contains("SHOW_CONTROL_FAILED"), "{stderr}");

    let counted = stats(absent, true);
    assert_eq!(counted.status.code(), Some(1), "{counted:?}");
    assert!(counted.stdout.is_empty(), "{counted:?}");
    let stderr = String::from_utf8_lossy(&counted.stderr).into_owned();
    assert!(stderr.starts_with("STATS_FAILED: "), "{stderr}");
    assert!(stderr.contains("STATS_CONTROL_FAILED"), "{stderr}");
}

#[test]
fn a_rejected_command_exits_three_with_a_single_delivered_result() {
    let control = FakeControl::new();
    let server = control.serve(vec![error_line("MANAGEMENT_UNAVAILABLE", "MANAGEMENT_NOT_ENABLED")]);
    let shown = show(control.socket());
    assert_eq!(shown.status.code(), Some(3), "{shown:?}");
    // 稳定错误与控制的拒绝 JSON 只能出现在一边。
    assert_ne!(shown.stdout.is_empty(), shown.stderr.is_empty(), "{shown:?}");
    let text = String::from_utf8_lossy(&shown.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&shown.stderr).into_owned();
    assert!(
        text.contains("SHOW_CONTROL_REJECTED") || stderr.contains("SHOW_CONTROL_REJECTED"),
        "{shown:?}"
    );
    assert_eq!(server.join().unwrap().len(), 1);

    let server = control.serve(vec![error_line("MANAGEMENT_UNAVAILABLE", "MANAGEMENT_NOT_ENABLED")]);
    let counted = stats(control.socket(), true);
    assert_eq!(counted.status.code(), Some(3), "{counted:?}");
    assert_ne!(counted.stdout.is_empty(), counted.stderr.is_empty(), "{counted:?}");
    assert_eq!(server.join().unwrap().len(), 1);
}

#[test]
fn mismatched_counter_names_fail_instead_of_truncating() {
    let control = FakeControl::new();
    let names = counter_names();
    let server = control.serve(vec![
        line(&status(5_000, "direct")),
        line(&statistics(5_100, 1_700_000_000, &names[..2])),
    ]);
    let output = stats(control.socket(), true);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    // 不一致在写出之前就拒绝，stdout 不会留下半份文档。
    assert!(output.stdout.is_empty(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(stderr.contains("STATS_SCHEMA_MISMATCH"), "{stderr}");
    server.join().unwrap();
}

#[test]
fn statistics_unavailable_still_delivers_the_status_part() {
    let control = FakeControl::new();
    let server = control.serve(vec![
        line(&status(5_000, "direct")),
        error_line("MANAGEMENT_UNAVAILABLE", "MANAGEMENT_NOT_ENABLED"),
    ]);
    let output = stats(control.socket(), true);
    // 退出码 5：stdout 仍是完整可解析的 `bee.stats.v1`，只是 `statistics` 部分不可得。
    assert_eq!(output.status.code(), Some(5), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(stderr.contains("STATS_STATISTICS_UNAVAILABLE"), "{stderr}");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert_eq!(stdout.matches('\n').count(), 1, "{stdout}");
    let document: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(document["schema"], "bee.stats.v1");
    assert_eq!(document["members"].as_u64(), Some(3));
    // 原因原样来自 owner 的拒绝回执，不换成我们的本地码。
    assert_eq!(document["statistics_error"]["reason"], "MANAGEMENT_NOT_ENABLED");
    assert!(document.get("counters").is_none(), "{document}");
    server.join().unwrap();
}

#[test]
fn stats_options_are_order_independent() {
    let control = FakeControl::new();
    let server = control.serve(vec![error_line("MANAGEMENT_UNAVAILABLE", "MANAGEMENT_NOT_ENABLED")]);
    let output = bee_command()
        .args(["member", "stats", "--socket"])
        .arg(control.socket())
        .arg("--json")
        .output()
        .unwrap();
    // 位置不影响解析：被拒绝仍然是 3，不会退化成参数错误 2。
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    server.join().unwrap();
}

/// File and directory names that look like other commands still belong to the selected leaf.
#[test]
fn show_and_stats_arguments_do_not_capture_other_subcommands() {
    for args in [
        &["identity", "create", "show"][..],
        &["identity", "show", "stats"][..],
        &["member", "rejoin", "begin", "show"][..],
    ] {
        let output = cli(args);
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(!stderr.contains("SHOW_STATS_BAD_ARGUMENTS"), "{args:?}");
        // 这些入口自己拒绝相对路径，退出码 1 而不是参数错误 2。
        assert_eq!(output.status.code(), Some(1), "{args:?} {stderr}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
}
