//! 对照目标业务与本机配置、运行状态，不发起连接。
use super::{Level, Report, gateway_selection, legacy_status};
use bee_core::{
    PeerContextId,
    management::{Effect, PacketProto},
    prefix::Prefix,
    routing::{is_lan, reserved_destination},
};
use bee_node::{
    management_rpc::{decode, hex},
    network_config::{Cidr, PacketAclSpec, PacketSelector},
};
use serde::Deserialize;
use serde_json::Value;
use std::{net::IpAddr, num::NonZeroU16, path::Path};

pub(super) struct Target {
    pub ip: IpAddr,
    pub protocol: PacketProto,
    pub port: NonZeroU16,
}

fn entries(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

fn context_id(status: &Value, mapping: &Value) -> Option<String> {
    let local = (
        decode(status["network_id"].as_str()?).ok()?,
        decode(mapping["local_gateway"].as_str()?).ok()?,
    );
    let remote = (
        decode(mapping["remote_network"].as_str()?).ok()?,
        decode(mapping["remote_gateway"].as_str()?).ok()?,
    );
    Some(hex(&PeerContextId::derive(local, remote).ok()?.bytes()))
}

impl Target {
    pub(super) fn inspect(
        &self,
        report: &mut Report,
        config: &Value,
        status: Result<Value, String>,
        socket: Option<&Path>,
    ) {
        let (protocol, number) = match self.protocol {
            PacketProto::Tcp => ("TCP", 6),
            PacketProto::Udp => ("UDP", 17),
            _ => unreachable!(),
        };
        report.add(
            "target",
            Level::Ok,
            format!(
                "{} {protocol} 目的端口 {}，仅检查本机状态，未发送探测包",
                self.ip, self.port
            ),
        );
        let status = status.unwrap_or_else(|error| {
            report.add(
                "node_status",
                Level::Error,
                format!("{error}，请核对成员进程和控制套接字权限"),
            );
            Value::Null
        });
        let (family, field) = if self.ip.is_ipv4() {
            ("IPv4", "node_ipv4")
        } else {
            ("IPv6", "node_ipv6")
        };
        if status[field] == self.ip.to_string() {
            report.add(
                "address",
                Level::Ok,
                "目标是本机报告的业务地址，请核对本机服务监听",
            );
        } else if status["address_forwarding_ready"] == false {
            report.add(
                "address",
                Level::Warning,
                "本机地址转发未就绪，请核对成员地址分配和治理状态",
            );
        } else if status["address_forwarding_ready"] == true && status[field].is_null() {
            report.add(
                "address",
                Level::Warning,
                format!("本机尚无可用的 {family} 业务地址。若从本机发起连接，请用 bee member status --json 查看 {field}。启动后等待地址确认，持续为空时核对地址池和成员分配"),
            );
        }
        self.peering(report, config, &status);
        self.acl(report, config);
        if let Some(socket) = socket {
            match legacy_status(socket) {
                Ok(view) => {
                    self.routes(report, &view["topology"]["routing"]);
                    self.flows(report, &view["scheduler"], number);
                    if let Some(reasons) = view["mesh"]["drop_reasons"].as_object() {
                        for (reason, count) in reasons {
                            if count.as_u64().is_some_and(|n| n > 0) {
                                report.add(
                                    "drop_reason",
                                    Level::Warning,
                                    format!("进程累计 {reason} × {count}，无法归因到本次目标"),
                                );
                            }
                        }
                    }
                }
                Err(error) => report.add(
                    "runtime",
                    Level::Error,
                    format!("无法读取路由、路径和丢包状态，{error}"),
                ),
            }
        }
        report.add("unknown", Level::Warning, "本机无法确认完整的成员地址归属、远端转发与防火墙、服务监听或回包。配置和运行状态可能不同，分次查询也可能发生变化");
        report.add("next", Level::Ok, format!("核对地址归属、两端有效规则和 {protocol} {} 监听，再对照双端应用收发及 bee member stats --json 的计数变化", self.port));
    }

    fn flows(&self, report: &mut Report, scheduler: &Value, protocol: u8) {
        let ip = self.ip.to_string();
        let mut found = false;
        for flow in entries(&scheduler["flows"]) {
            if flow["destination"] != ip
                || flow["protocol"] != protocol
                || flow["destination_port"] != self.port.get()
            {
                continue;
            }
            found = true;
            let path = flow["path"].as_str();
            let installed = entries(&scheduler["paths"])
                .iter()
                .find(|p| path.is_some() && p["path"].as_str() == path);
            let (level, route) = match installed
                .and_then(|p| Some((p["peer"].as_str()?, p["next_hop"].as_str()?)))
            {
                Some((peer, next)) if peer == next => (Level::Ok, format!("直连 {peer}")),
                Some((peer, next)) => (Level::Ok, format!("经 {next} 中继至 {peer}")),
                None => (Level::Warning, "未见对应的已安装路径，下一跳未知".into()),
            };
            report.add(
                "flow",
                level,
                format!(
                    "源地址 {}，源端口 {}，绑定路径 {}，{route}。绑定不证明业务送达",
                    flow["source"],
                    flow["source_port"],
                    path.unwrap_or("未知")
                ),
            );
        }
        if !found
            || [("flows", "flows_total"), ("paths", "paths_total")]
                .iter()
                .any(|&(key, total)| {
                    scheduler[total]
                        .as_u64()
                        .is_some_and(|n| n > entries(&scheduler[key]).len() as u64)
                })
        {
            report.add(
                "flow_view",
                Level::Warning,
                if found {
                    "流或路径列表已截断，可能还有其他绑定"
                } else {
                    "本机报告中未见匹配的流绑定，列表可能不完整，无法判断实际路径或拒绝原因"
                },
            );
        }
    }

    fn covers(&self, prefix: Cidr) -> bool {
        Prefix::new(prefix.address(), prefix.prefix_len()).is_some_and(|p| p.contains(self.ip))
    }

    fn matches_prefix(&self, value: &Value) -> bool {
        value
            .as_str()
            .and_then(|s| s.parse().ok())
            .is_some_and(|p| self.covers(p))
    }

    fn routes(&self, report: &mut Report, routing: &Value) {
        if reserved_destination(self.ip) {
            report.add(
                "route",
                Level::Warning,
                "属于 Bee 路由拒绝的保留目的地址，请核对目标 IP",
            );
            return;
        }
        if !routing.is_object() {
            report.add(
                "route",
                Level::Warning,
                "路由公告未启用或状态不可用，无法判断子网和出口路由",
            );
            return;
        }
        if routing["version"].as_u64().is_none() || routing["materialized"] != routing["version"] {
            report.add(
                "route",
                Level::Warning,
                format!(
                    "路由表版本 {}，已安装版本 {}，无法确认当前公告已生效",
                    routing["version"], routing["materialized"]
                ),
            );
        }
        for prefix in entries(&routing["blocked_prefixes"]) {
            if self.matches_prefix(prefix) {
                report.add(
                    "route",
                    Level::Warning,
                    format!("路由视图阻止前缀 {prefix}，请核对接收策略"),
                );
                return;
            }
        }
        for conflict in entries(&routing["conflicts"]) {
            if self.matches_prefix(&conflict["prefix"]) {
                report.add(
                    "route",
                    Level::Warning,
                    format!(
                        "前缀 {} 存在冲突，不能回退到覆盖路由，请核对公告组",
                        conflict["prefix"]
                    ),
                );
                return;
            }
        }
        let best = entries(&routing["routes"])
            .iter()
            .filter_map(|route| {
                let prefix = route["prefix"].as_str()?.parse::<Cidr>().ok()?;
                (route["status"] == "active" && self.covers(prefix)).then_some((prefix, route))
            })
            .max_by_key(|(prefix, _)| prefix.prefix_len());
        match best {
            Some((prefix, _)) if prefix.prefix_len() == 0 && is_lan(self.ip) => {
                let action = match routing["exit_allow_lan"].as_bool() {
                    Some(true) => "绕过出口",
                    Some(false) => "拒绝",
                    None => "处理方式未知",
                };
                report.add(
                    "route",
                    Level::Warning,
                    format!("仅匹配默认公告，局域网目标按出口策略{action}，请核对更具体的路由"),
                );
            }
            Some((prefix, route)) => report.add(
                "route",
                Level::Ok,
                format!(
                    "最长匹配的活动公告 {prefix}，公告节点 {}，尚不能确认实际选路",
                    route["advertiser"]
                ),
            ),
            None => report.add(
                "route",
                Level::Warning,
                "未见匹配的活动公告，请核对成员地址、跨网导入前缀和路由授权",
            ),
        }
    }

    fn peering(&self, report: &mut Report, config: &Value, status: &Value) {
        let dynamic = &config["peering_dynamic"];
        let dynamic = if dynamic.is_object() {
            std::slice::from_ref(dynamic)
        } else {
            entries(dynamic)
        };
        let mut matched = false;
        for mapping in entries(&config["peering"]).iter().chain(dynamic) {
            for prefix in entries(&mapping["import_prefixes"])
                .iter()
                .filter(|p| self.matches_prefix(p))
            {
                matched = true;
                report.add(
                    "peering",
                    Level::Ok,
                    format!(
                        "配置中匹配跨网导入前缀 {prefix}，远端网络 {}，配置的本侧网关 {}",
                        mapping["remote_network"],
                        mapping["local_gateway"].as_str().unwrap_or("未知")
                    ),
                );
                let context = context_id(status, mapping);
                let Some(runtime) = entries(&status["peering"]["mappings"])
                    .iter()
                    .find(|m| context.is_some() && m["context"].as_str() == context.as_deref())
                else {
                    report.add(
                        "gateway",
                        Level::Warning,
                        "无法从配置与运行状态关联跨网上下文，请核对动态声明或静态网关配置",
                    );
                    continue;
                };
                let context = runtime["context"].as_str().unwrap_or("未知");
                gateway_selection(report, runtime, context);
                let handshake = runtime["handshake"].as_str().unwrap_or("未知");
                let level = if matches!(handshake, "established" | "not_applicable") {
                    Level::Ok
                } else {
                    Level::Warning
                };
                let reason = runtime["last_rejection"].as_str().unwrap_or("未报告");
                report.add("gateway", level, format!(
                    "上下文 {context}，本侧网关 {}，握手 {handshake}，该上下文最近拒绝原因 {reason}，不能归因到目标端口",
                    runtime["local_gateway"]
                ));
            }
        }
        if !matched {
            report.add("peering", Level::Ok, "本机配置中未见匹配的跨网导入前缀");
        }
    }

    fn acl(&self, report: &mut Report, config: &Value) {
        let mut matched = false;
        for value in entries(&config["packet_acl"]) {
            let Ok(rule) = PacketAclSpec::deserialize(value) else {
                report.add(
                    "packet_acl",
                    Level::Warning,
                    "本机配置含无法解析的包过滤规则，请核对 packet_acl",
                );
                continue;
            };
            let proto = PacketProto::from(rule.proto);
            if rule.effect != Effect::Deny
                || (proto != PacketProto::Any && proto != self.protocol)
                || rule
                    .dst_ports
                    .is_some_and(|ports| !(ports.first()..=ports.last()).contains(&self.port.get()))
                || matches!(rule.dst, PacketSelector::Prefix(prefix) if !self.covers(prefix))
                || matches!(rule.src, PacketSelector::Prefix(prefix) if prefix.address().is_ipv4() != self.ip.is_ipv4())
            {
                continue;
            }
            matched = true;
            report.add("packet_acl", Level::Warning, format!(
                "本机配置含候选拒绝规则 {}，优先级 {}，源 {}，目标 {}。请核对节点身份、源端口、有效期和实际生效的规则顺序",
                hex(&rule.rule), rule.priority, rule.src, rule.dst
            ));
        }
        if !matched {
            report.add(
                "packet_acl",
                Level::Warning,
                "未发现匹配的本机配置拒绝规则，治理规则及实际放行结果未知",
            );
        }
    }
}
