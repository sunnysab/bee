//! 对照目标业务与本机配置、运行状态，不发起连接。
use super::{Level, Report, Status, local_status};
use anyhow::Result;
use bee_core::management::{Effect, PacketProto};
use bee_core::{
    network_config::{Cidr, PacketAclSpec, PacketSelector},
    prefix::Prefix,
    routing::{is_lan, reserved_destination},
};
use bee_node::management_rpc::hex;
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

impl Target {
    pub(super) fn inspect(
        &self,
        report: &mut Report,
        config: Option<&Value>,
        status: Result<Status>,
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
        let status = match status {
            Ok(status) => {
                self.address(report, &status.response.node);
                Some(status)
            }
            Err(error) => {
                report.add(
                    "node_status",
                    Level::Error,
                    format!("{error:#}，请核对成员进程和控制入口权限"),
                );
                None
            }
        };
        self.peering(report, status.as_ref());
        if let Some(config) = config {
            self.acl(report, config);
        } else {
            report.add("config_checks", Level::Warning, "配置不可用，未检查本地 ACL");
        }
        if let Some(socket) = socket {
            match local_status(socket) {
                Ok(view) => {
                    let routing = match &view.topology {
                        Some(bee::member_status::TopologyStatus::Enabled(topology)) => topology.routing.as_ref(),
                        _ => None,
                    };
                    self.routes(report, routing);
                    self.flows(report, &view.scheduler, number);
                    super::member_paths(report, &view);
                    for (reason, count) in &view.mesh.drop_reasons {
                        if *count > 0 {
                            report.add(
                                "drop_reason",
                                Level::Warning,
                                format!("进程累计 {reason} × {count}，无法归因到本次目标"),
                            );
                        }
                    }
                }
                Err(error) => report.add(
                    "runtime",
                    Level::Error,
                    format!("无法读取路由、路径和丢包状态，{error:#}"),
                ),
            }
        }
        report.add("unknown", Level::Warning, "本机无法确认完整的成员地址归属、远端转发与防火墙、服务监听或回包。配置和运行状态可能不同，分次查询也可能发生变化");
        report.add("next", Level::Ok, format!("核对地址归属、两端有效规则和 {protocol} {} 监听，再对照双端应用收发及 bee member stats --json 的计数变化", self.port));
    }

    fn flows(&self, report: &mut Report, scheduler: &bee::member_status::SchedulerStatus, protocol: u8) {
        let ip = self.ip;
        let mut found = false;
        for flow in &scheduler.flows {
            if flow.destination != ip || flow.protocol != protocol || flow.destination_port != self.port.get() {
                continue;
            }
            found = true;
            let installed = scheduler.paths.iter().find(|path| path.path == flow.path);
            let (level, route) = match installed {
                Some(path) if path.peer == path.next_hop => (Level::Ok, format!("直连 {}", hex(&path.peer))),
                Some(path) => (
                    Level::Ok,
                    format!("经 {} 中继至 {}", hex(&path.next_hop), hex(&path.peer)),
                ),
                None => (Level::Warning, "未见对应的已安装路径，下一跳未知".into()),
            };
            report.add(
                "flow",
                level,
                format!(
                    "源地址 {}，源端口 {}，绑定路径 {}，{route}。绑定不证明业务送达",
                    flow.source,
                    flow.source_port,
                    hex(&flow.path)
                ),
            );
        }
        if !found || scheduler.flows_total > scheduler.flows.len() || scheduler.paths_total > scheduler.paths.len() {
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

    fn matches_prefix(&self, value: &str) -> bool {
        value.parse::<Cidr>().ok().is_some_and(|p| self.covers(p))
    }

    fn routes(&self, report: &mut Report, routing: Option<&bee::RoutingObservation>) {
        if reserved_destination(self.ip) {
            report.add(
                "route",
                Level::Warning,
                "属于 Bee 路由拒绝的保留目的地址，请核对目标 IP",
            );
            return;
        }
        let Some(routing) = routing else {
            report.add(
                "route",
                Level::Warning,
                "路由公告未启用或状态不可用，无法判断子网和出口路由",
            );
            return;
        };
        if routing.materialized != routing.version {
            report.add(
                "route",
                Level::Warning,
                format!(
                    "路由表版本 {}，已安装版本 {}，无法确认当前公告已生效",
                    routing.version, routing.materialized
                ),
            );
        }
        for prefix in &routing.blocked_prefixes {
            if self.matches_prefix(prefix) {
                report.add(
                    "route",
                    Level::Warning,
                    format!("路由视图阻止前缀 {prefix}，请核对接收策略"),
                );
                return;
            }
        }
        for conflict in &routing.conflicts {
            if self.matches_prefix(&conflict.prefix) {
                report.add(
                    "route",
                    Level::Warning,
                    format!("前缀 {} 存在冲突，不能回退到覆盖路由，请核对公告组", conflict.prefix),
                );
                return;
            }
        }
        let best = routing
            .routes
            .iter()
            .filter_map(|route| {
                let prefix = route.advertisement.prefix.parse::<Cidr>().ok()?;
                (route.status == bee::RoutingRouteStatus::Active && self.covers(prefix)).then_some((prefix, route))
            })
            .max_by_key(|(prefix, _)| prefix.prefix_len());
        match best {
            Some((prefix, _)) if prefix.prefix_len() == 0 && is_lan(self.ip) => {
                let action = if routing.exit_allow_lan {
                    "绕过出口"
                } else {
                    "拒绝"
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
                    hex(&route.advertisement.advertiser)
                ),
            ),
            None => report.add(
                "route",
                Level::Warning,
                "未见匹配的活动公告，请核对成员地址、跨网导入前缀和路由授权",
            ),
        }
    }

    fn address(&self, report: &mut Report, node: &bee::NodeStatus) {
        let (family, field, address) = match self.ip {
            IpAddr::V4(_) => ("IPv4", "node_ipv4", node.ipv4.map(IpAddr::V4)),
            IpAddr::V6(_) => ("IPv6", "node_ipv6", node.ipv6.map(IpAddr::V6)),
        };
        if address == Some(self.ip) {
            report.add("address", Level::Ok, "目标是本机报告的业务地址，请核对本机服务监听");
        } else if !node.address_forwarding_ready {
            report.add(
                "address",
                Level::Warning,
                "本机地址转发未就绪，请核对成员地址分配和治理状态",
            );
        } else if address.is_none() {
            report.add(
                "address",
                Level::Warning,
                format!("本机尚无可用的 {family} 业务地址。若从本机发起连接，请用 bee member status --json 查看 {field}。启动后等待地址确认，持续为空时核对地址池和成员分配"),
            );
        }
    }

    fn peering(&self, report: &mut Report, status: Option<&Status>) {
        let Some(status) = status else { return };
        let Some(peering) = status.response.peering.as_ref() else {
            return;
        };
        if peering.relations.is_empty() {
            report.add("peering", Level::Warning, "运行状态没有跨网关系，无法按目标确认路径");
            return;
        }
        for relation in &peering.relations {
            let level = if relation.active && relation.missing.is_empty() {
                Level::Ok
            } else {
                Level::Warning
            };
            let missing = if relation.missing.is_empty() {
                "无".to_owned()
            } else {
                relation.missing.join(",")
            };
            report.add(
                "peering",
                level,
                format!(
                    "跨网关系 {} 活跃={} 已选路径={} 缺失={missing}",
                    relation.relation, relation.active, relation.selected_path
                ),
            );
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
                rule.rule, rule.priority, rule.src, rule.dst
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
