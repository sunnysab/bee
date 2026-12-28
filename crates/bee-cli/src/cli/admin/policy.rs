//! 节点资源授权、逐包 ACL 和按连接发起方向匹配的有状态防火墙。
use super::{
    client::Client,
    governance::{Signed, SigningArgs},
};
use crate::cli::{endpoint::Connection, error::CliError};
use anyhow::Result;
use bee_core::{
    NodeId, SessionScope,
    encoding::decode,
    firewall::Direction,
    management::{self as gov, Action, Effect, OpId, PERMANENT, ResourceId, RuleId},
    multicast::authorization::{MulticastRole, grant_resource},
    network_config::{Cidr, PacketAclSpec, PacketPorts, PacketProtocol, PacketSelector},
    routing::CidrPrefix,
};
use std::{
    io::Write,
    net::IpAddr,
    num::{NonZeroU32, NonZeroU64},
    time::{SystemTime, UNIX_EPOCH},
};

fn id(text: &str) -> Result<[u8; 32], &'static str> {
    decode(text)
        .filter(|v| *v != [0; 32])
        .ok_or("请输入非零的 64 位小写十六进制 ID")
}

fn existing_op(text: &str) -> Result<OpId, &'static str> {
    text.parse()
        .ok()
        .filter(|op| *op != OpId::NONE)
        .ok_or("请输入非零操作 ID")
}

fn effect(text: &str) -> Result<Effect, &'static str> {
    match text {
        "allow" => Ok(Effect::Allow),
        "deny" => Ok(Effect::Deny),
        _ => Err("应为 allow 或 deny"),
    }
}

fn ports(text: &str) -> Result<PacketPorts, &'static str> {
    text.parse()
        .map_err(|_| "端口应为 1 至 65535 的整数或升序范围，例如 443 或 8000-8080")
}

fn interval(ports: Option<PacketPorts>) -> (u16, u16) {
    ports.map_or((0, 0), |p| (p.first(), p.last()))
}

fn prefix(text: &str) -> Result<CidrPrefix, bee_core::Error> {
    let cidr: Cidr = text.parse()?;
    CidrPrefix::new(cidr.address(), cidr.prefix_len())
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub(super) enum Protocol {
    Tcp,
    Udp,
    Icmp,
    IcmpEcho,
}

fn direction(text: &str) -> Result<Direction, &'static str> {
    match text {
        "local-to-remote" => Ok(Direction::LocalToRemote),
        "remote-to-local" => Ok(Direction::RemoteToLocal),
        _ => Err("应为 local-to-remote 或 remote-to-local"),
    }
}

#[derive(clap::Args)]
pub(super) struct Scope {
    /// 本网成员间由源地址向目标地址发起连接
    #[arg(long)]
    members: bool,
    /// 跨网网关对的上下文 ID
    #[arg(long, value_parser=id, value_name="HEX", conflicts_with="members", required_unless_present="members")]
    context: Option<[u8; 32]>,
}

impl Scope {
    fn resolve(self, head: &bee::GovernanceHead) -> Result<[u8; 32]> {
        let member = SessionScope::Member(head.network).bytes();
        match self.context {
            None => Ok(member),
            Some(context) if context == member => Err(CliError::bad_arguments("USE_MEMBERS_FOR_LOCAL_FIREWALL").into()),
            Some(context) => Ok(context),
        }
    }
}

#[derive(clap::Subcommand)]
pub(super) enum Firewall {
    /// 列出已提交的有状态规则
    List,
    /// 允许或拒绝源向目标发起连接，已有连接的回复由连接跟踪处理
    Set {
        #[command(flatten)]
        options: SigningArgs,
        #[command(flatten)]
        scope: Scope,
        /// 生成新规则 ID，不覆盖已有规则
        #[arg(long, required_unless_present = "rule", conflicts_with = "rule")]
        new_rule: bool,
        /// 更新已有规则
        #[arg(long)]
        rule: Option<RuleId>,
        /// 限定当前操作 ID；更新时省略则从该上下文查询
        #[arg(long, requires="rule", value_parser=existing_op)]
        expected_op: Option<OpId>,
        /// 跨网发起方向：local-to-remote 或 remote-to-local
        #[arg(long, value_parser=direction, conflicts_with="members", required_unless_present="members")]
        direction: Option<Direction>,
        #[arg(long, value_parser=prefix, value_name="CIDR")]
        source: CidrPrefix,
        #[arg(long, value_parser=prefix, value_name="CIDR")]
        destination: CidrPrefix,
        /// icmp 和 icmp-echo 均按地址族匹配 Echo 请求
        #[arg(long, value_enum)]
        protocol: Protocol,
        #[arg(long, value_parser=effect, value_name="allow|deny")]
        effect: Effect,
        #[arg(long)]
        priority: u16,
        #[arg(long, required_unless_present = "ttl", conflicts_with = "ttl")]
        permanent: bool,
        #[arg(long, value_name = "SECONDS")]
        ttl: Option<NonZeroU64>,
        #[arg(long, value_parser=ports, value_name="PORT|FIRST-LAST")]
        source_ports: Option<PacketPorts>,
        #[arg(long, value_parser=ports, value_name="PORT|FIRST-LAST")]
        destination_ports: Option<PacketPorts>,
    },
    /// 删除防火墙规则
    Remove {
        #[command(flatten)]
        options: SigningArgs,
        #[command(flatten)]
        scope: Scope,
        #[arg(long)]
        rule: RuleId,
        /// 限定当前操作 ID；省略则从该上下文查询
        #[arg(long, value_parser=existing_op)]
        expected_op: Option<OpId>,
    },
}

fn firewall_op(client: &Client, context: [u8; 32], rule: RuleId, expected: Option<OpId>) -> Result<OpId> {
    if let Some(op) = expected {
        return Ok(op);
    }
    client
        .rpc
        .firewall()
        .list()?
        .items
        .into_iter()
        .find(|row| row.rule.context == context && row.rule.rule == rule)
        .map(|row| row.op)
        .filter(|op| *op != OpId::NONE)
        .ok_or_else(|| CliError::precondition("FIREWALL_RULE_NOT_FOUND").into())
}

impl Firewall {
    pub(super) fn run(self, connection: Connection) -> Result<()> {
        match self {
            Self::List => {
                let client = Client::connect(connection)?;
                client.output(&Client::listing(&client.rpc.firewall().list()?)?)
            }
            Self::Remove {
                options,
                scope,
                rule,
                expected_op,
            } => Signed { connection, options }.execute_with(|client, head| {
                let context = scope.resolve(head)?;
                Ok(Action::RemoveFirewallRule(gov::RemoveFirewallRule {
                    context,
                    rule,
                    expected_op: firewall_op(client, context, rule, expected_op)?,
                }))
            }),
            Self::Set {
                options,
                scope,
                new_rule,
                rule,
                expected_op,
                direction,
                source,
                destination,
                protocol,
                effect,
                priority,
                permanent: _,
                ttl,
                source_ports,
                destination_ports,
            } => {
                let (protocol, icmp_type) = match protocol {
                    Protocol::Tcp => (6, 0),
                    Protocol::Udp => (17, 0),
                    Protocol::Icmp | Protocol::IcmpEcho => {
                        if source_ports.is_some() || destination_ports.is_some() {
                            return Err(CliError::bad_arguments("ICMP_PORTS_NOT_ALLOWED").into());
                        }
                        if source.addr().is_ipv4() { (1, 8) } else { (58, 128) }
                    }
                };
                if source.addr().is_ipv4() != destination.addr().is_ipv4() {
                    return Err(CliError::bad_arguments("FIREWALL_ADDRESS_FAMILY_MISMATCH").into());
                }
                let valid_until = match ttl {
                    None => PERMANENT,
                    Some(ttl) => SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_err(|_| CliError::precondition("CLOCK_UNAVAILABLE"))?
                        .as_secs()
                        .checked_add(ttl.get())
                        .filter(|until| *until != PERMANENT)
                        .ok_or_else(|| CliError::bad_arguments("INVALID_FIREWALL_TTL"))?,
                };
                let rule = match rule {
                    Some(rule) => rule,
                    None => RuleId::try_from(bee_core::random::<16>()?)?,
                };
                Signed { connection, options }.execute_with(|client, head| {
                    let context = scope.resolve(head)?;
                    let expected_op = if new_rule {
                        OpId::NONE
                    } else {
                        firewall_op(client, context, rule, expected_op)?
                    };
                    Ok(Action::PutFirewallRule(gov::PutFirewallRule {
                        expected_op,
                        rule: gov::FirewallRule {
                            context,
                            rule,
                            priority,
                            init_direction: direction.unwrap_or(Direction::LocalToRemote),
                            src: source,
                            dst: destination,
                            protocol,
                            src_ports: interval(source_ports),
                            dst_ports: interval(destination_ports),
                            icmp_type,
                            icmp_code: 0,
                            effect,
                            valid_until,
                        },
                    }))
                })
            }
        }
    }
}

fn configuration<T: serde::de::DeserializeOwned>(text: &str) -> Result<T, serde::de::value::Error> {
    T::deserialize(serde::de::value::StrDeserializer::new(text))
}

use super::directory::expiry as term;
fn packet_protocol(text: &str) -> Result<PacketProtocol, &'static str> {
    use bee_core::network_config::PacketProtocolName;
    if let Some(name) = PacketProtocolName::parse_name(text) {
        return Ok(PacketProtocol::Named(name));
    }
    let n = text.parse().map_err(|_| "请输入协议名或 0 至 255 的协议号")?;
    Ok(PacketProtocolName::from_number(n)
        .filter(|_| n != 0)
        .map_or(PacketProtocol::Other(n), PacketProtocol::Named))
}

fn resource(text: &str) -> Result<(ResourceId, Option<NodeId>), &'static str> {
    if let Some(node) = text.strip_prefix("node:") {
        let node = id(node)?;
        Ok((gov::node_resource(&node), Some(node)))
    } else {
        Ok((text.parse().map_err(|_| "请输入资源 ID 或 node:节点ID")?, None))
    }
}

fn role(text: &str) -> Result<MulticastRole, &'static str> {
    match text {
        "publish" => Ok(MulticastRole::Publish),
        "subscribe" => Ok(MulticastRole::Subscribe),
        "relay" => Ok(MulticastRole::Relay),
        _ => Err("请输入 publish、subscribe 或 relay"),
    }
}

fn multicast_source(text: &str) -> Result<Option<IpAddr>, std::net::AddrParseError> {
    if text == "any" {
        Ok(None)
    } else {
        text.parse().map(Some)
    }
}

#[derive(clap::Args)]
pub(super) struct Remove {
    #[command(flatten)]
    options: SigningArgs,
    #[arg(long)]
    rule: RuleId,
    /// 限定当前操作 ID；省略则查询对应类型的规则
    #[arg(long, value_parser=existing_op)]
    expected: Option<OpId>,
}

impl Remove {
    fn run(self, connection: Connection, packet: bool) -> Result<()> {
        let Self {
            options,
            rule,
            expected,
        } = self;
        Signed { connection, options }.execute_with(|client, _| {
            let expected = match expected {
                Some(op) => op,
                None => client
                    .rpc
                    .acl()
                    .rules()?
                    .items
                    .iter()
                    .find_map(|row| match (packet, row) {
                        (true, bee::AclRuleRecord::Packet(row)) if row.rule.rule == rule => Some(row.op),
                        (false, bee::AclRuleRecord::Node(row)) if row.rule == rule => Some(row.op),
                        _ => None,
                    })
                    .filter(|op| *op != OpId::NONE)
                    .ok_or_else(|| CliError::precondition("ACL_RULE_NOT_FOUND"))?,
            };
            Ok(if packet {
                Action::RemovePacketAclRule(gov::RemovePacketAclRule { rule, expected })
            } else {
                Action::RemoveAclRule(gov::RemoveAclRule { rule, expected })
            })
        })
    }
}

#[derive(clap::Subcommand)]
pub(super) enum Acl {
    /// 列出访问控制规则
    List,
    /// 设置本网成员间的默认访问策略
    SetDefault {
        #[command(flatten)]
        options: SigningArgs,
        #[arg(long, value_parser=effect, value_name="allow|deny")]
        effect: Effect,
    },
    /// 判断主体对资源的访问权限，节点互通使用 node:节点ID
    Evaluate {
        #[arg(value_parser=id)]
        subject: NodeId,
        #[arg(value_parser=resource)]
        resource: (ResourceId, Option<NodeId>),
    },
    /// 离线计算组播或广播的治理资源 ID
    MulticastResource {
        #[arg(long, value_parser=role, value_name="publish|subscribe|relay")]
        role: MulticastRole,
        /// 虚拟域编号；当前运行时使用 1
        #[arg(long)]
        domain: NonZeroU32,
        /// 精确组播或 IPv4 广播地址
        #[arg(long)]
        group: IpAddr,
        /// any 表示组级规则，IP 表示来源级规则
        #[arg(long, value_parser=multicast_source, value_name="IP|any")]
        source: OptionSource,
    },
    /// 设置节点对资源的访问权限
    Put {
        #[command(flatten)]
        options: SigningArgs,
        #[arg(long)]
        rule: RuleId,
        #[arg(long, value_parser=id)]
        subject: NodeId,
        #[arg(long, value_parser=resource, value_name="ID|node:HEX")]
        resource: (ResourceId, Option<NodeId>),
        #[arg(long, value_parser=effect,value_name="allow|deny")]
        effect: Effect,
        #[arg(long, value_parser=term, default_value="permanent", value_name="UNIX_SECONDS|permanent")]
        valid_until: u64,
    },
    /// 设置逐包规则，源和目标可用 any、CIDR 或 node:HEX，不自动放行回包
    PutPacket {
        #[command(flatten)]
        options: SigningArgs,
        #[arg(long)]
        rule: RuleId,
        #[arg(long)]
        priority: u16,
        #[arg(long,value_parser=configuration::<PacketSelector>)]
        src: PacketSelector,
        #[arg(long,value_parser=configuration::<PacketSelector>)]
        dst: PacketSelector,
        /// any、tcp、udp、icmp、icmpv6 或协议号
        #[arg(long,value_parser=packet_protocol)]
        proto: PacketProtocol,
        #[arg(long,value_parser=ports,value_name="PORT|FIRST-LAST")]
        src_ports: Option<PacketPorts>,
        #[arg(long,value_parser=ports,value_name="PORT|FIRST-LAST")]
        dst_ports: Option<PacketPorts>,
        #[arg(long,value_parser=effect,value_name="allow|deny")]
        effect: Effect,
        #[arg(long,value_parser=term,default_value="permanent",value_name="UNIX_SECONDS|permanent")]
        valid_until: u64,
    },
    /// 删除节点访问规则
    Remove(Remove),
    /// 删除逐包规则
    RemovePacket(Remove),
}

// --source 必须显式指定；any 对应领域值 None，而不是省略参数。
type OptionSource = Option<IpAddr>;

impl Acl {
    pub(super) fn run(self, connection: Connection) -> Result<()> {
        match self {
            Self::List => {
                let client = Client::connect(connection)?;
                client.output(&Client::listing(&client.rpc.acl().rules()?)?)
            }
            Self::Evaluate {
                subject,
                resource: (resource, target),
            } => {
                let client = Client::connect(connection)?;
                client.output(&Client::value(&client.rpc.acl().evaluate(
                    &subject,
                    &resource,
                    target.as_ref(),
                )?)?)
            }
            Self::MulticastResource {
                role,
                domain,
                group,
                source,
            } => {
                if group.is_unspecified()
                    || (group.is_ipv6() && !group.is_multicast())
                    || source.is_some_and(|ip| {
                        ip.is_ipv4() != group.is_ipv4()
                            || ip.is_unspecified()
                            || ip.is_multicast()
                            || matches!(ip,IpAddr::V4(addr) if addr.is_broadcast())
                    })
                {
                    return Err(CliError::bad_arguments("INVALID_MULTICAST_GROUP_OR_SOURCE").into());
                }
                let resource = grant_resource(role, domain.get(), group, source);
                let mut out = std::io::stdout().lock();
                if connection.json {
                    writeln!(out, "{}", serde_json::json!({"resource":resource.to_string()}))?;
                } else {
                    writeln!(out, "{resource}")?;
                }
                Ok(())
            }
            Self::SetDefault { options, effect } => {
                Signed { connection, options }.execute(Action::SetNodeDefault(effect))
            }
            Self::Put {
                options,
                rule,
                subject,
                resource: (resource, _),
                effect,
                valid_until,
            } => Signed { connection, options }.execute(Action::PutAclRule(gov::PutAclRule {
                rule,
                subject,
                resource,
                effect,
                valid_until,
            })),
            Self::PutPacket {
                options,
                rule,
                priority,
                src,
                dst,
                proto,
                src_ports,
                dst_ports,
                effect,
                valid_until,
            } => {
                let spec = PacketAclSpec {
                    rule,
                    priority,
                    src,
                    dst,
                    proto,
                    src_ports,
                    dst_ports,
                    effect,
                    valid_until,
                };
                spec.validate()
                    .map_err(|e| CliError::invalid_input("INVALID_PACKET_ACL", e))?;
                Signed { connection, options }.execute(Action::PutPacketAclRule((&spec).into()))
            }
            Self::Remove(args) => args.run(connection, false),
            Self::RemovePacket(args) => args.run(connection, true),
        }
    }
}
