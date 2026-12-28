//! 统一跨网治理动作的命令行字段解析。
use super::{CliError, Result, access, bad, governance::Signed};
use clap::{Args, Subcommand};
fn number<T: std::str::FromStr>(value: &str) -> Result<T> {
    value.parse().map_err(|_| bad())
}
use bee_core::encoding::decode;
use bee_core::management::{self as g, Action, PeeringMemberSelector as Selector, PortRange};

pub(super) fn selector(text: &str) -> Result<Selector> {
    let mut parts = text.split(':');
    let result = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some("node"), Some(node), None, None) => Selector::Fixed(decode(node).ok_or_else(bad)?),
        (Some("guest"), Some("*"), None, None) => Selector::GuestAny,
        (Some("guest"), Some(guest), None, None) => Selector::Guest(decode(guest).ok_or_else(bad)?),
        (Some("all"), None, None, None) => Selector::Dynamic {
            group: None,
            include_future: false,
        },
        (Some("all"), Some("future"), None, None) => Selector::Dynamic {
            group: None,
            include_future: true,
        },
        (Some("group"), Some(group), None, None) => Selector::Dynamic {
            group: Some(number(group)?),
            include_future: false,
        },
        (Some("group"), Some(group), Some("future"), None) => Selector::Dynamic {
            group: Some(number(group)?),
            include_future: true,
        },
        _ => return Err(bad()),
    };
    result.validate().map_err(|_| bad())?;
    Ok(result)
}

pub(super) fn ports(text: &str) -> Result<PortRange> {
    let range: bee_core::network_config::PacketPorts = text.parse().map_err(|_| bad())?;
    PortRange::new(range.first(), range.last()).map_err(|_| bad())
}

pub(super) fn prefix(text: &str) -> Result<bee_core::routing::CidrPrefix> {
    let cidr: bee_core::network_config::Cidr = text.parse().map_err(|_| bad())?;
    let prefix = bee_core::routing::CidrPrefix::new(cidr.address(), cidr.prefix_len()).map_err(|_| bad())?;
    if prefix.is_default() || !prefix.routable() {
        return Err(bad());
    }
    Ok(prefix)
}

pub(super) fn relation(text: &str) -> super::Result<g::PeeringRelationId> {
    g::PeeringRelationId::from_bytes(bee_core::encoding::decode(text).ok_or_else(bad)?).map_err(|_| bad())
}
use super::directory::expiry;
pub(super) fn dht(s: &str) -> Result<g::DhtMode> {
    match s {
        "off" => Ok(g::DhtMode::Off),
        "lookup" => Ok(g::DhtMode::Lookup),
        "announce" => Ok(g::DhtMode::Announce),
        _ => Err(bad()),
    }
}
fn visibility(s: &str) -> Result<g::DiscoveryVisibility> {
    match s {
        "on-demand" => Ok(g::DiscoveryVisibility::OnDemand),
        "list-allowed" => Ok(g::DiscoveryVisibility::ListAllowed),
        "shared-directory" => Ok(g::DiscoveryVisibility::SharedDirectory),
        _ => Err(bad()),
    }
}
fn role(s: &str) -> Result<g::RelayPolicyRole> {
    match s {
        "borrow" => Ok(g::RelayPolicyRole::Borrow),
        "provide" => Ok(g::RelayPolicyRole::Provide),
        _ => Err(bad()),
    }
}
pub(super) fn hex<const N: usize>(s: &str) -> Result<[u8; N]> {
    decode(s).filter(|b| *b != [0; N]).ok_or_else(bad)
}

#[derive(Args)]
pub(super) struct Target {
    /// 关系 ID；已有规则或唯一关系可确定时省略。
    #[arg(long,value_parser=relation,value_name="HEX")]
    relation: Option<g::PeeringRelationId>,
    /// 条件更新操作 ID；全零表示只创建。省略时读取当前治理视图。
    #[arg(long, value_name = "HEX")]
    expected_op: Option<g::OpId>,
}
#[derive(Args)]
pub(super) struct Version {
    #[command(flatten)]
    target: Target,
    /// 新策略版本；默认在当前版本上加一。
    #[arg(long,value_parser=clap::value_parser!(u64).range(1..))]
    version: Option<u64>,
    #[arg(long,value_parser=expiry,default_value="never",value_name="UNIX_SECONDS|never")]
    pub expires: u64,
}
#[derive(Args)]
struct Activation {
    /// 启用；省略开关时保留当前状态，首次创建默认禁用。
    #[arg(long, conflicts_with = "disabled")]
    enabled: bool,
    /// 明确禁用。
    #[arg(long)]
    disabled: bool,
}
impl Activation {
    fn explicit(&self) -> bool {
        self.enabled || self.disabled
    }
    fn resolve(&self, previous: bool) -> bool {
        self.enabled || (!self.disabled && previous)
    }
}
#[derive(Args)]
pub(super) struct Relation {
    #[arg(long,value_parser=hex::<6>,value_name="HEX")]
    remote_network: bee_core::NetworkId,
    #[arg(long,value_parser=hex::<32>,value_name="HEX")]
    remote_root: [u8; 32],
    /// 新关系代次；默认在当前代次上加一。
    #[arg(long,value_parser=clap::value_parser!(u64).range(1..))]
    generation: Option<u64>,
    #[arg(long, value_name = "UNIX_SECONDS")]
    not_before: u64,
    #[arg(long,value_parser=expiry,default_value="never",value_name="UNIX_SECONDS|never")]
    expires: u64,
    /// 条件更新操作 ID；全零表示只创建，省略时读取当前治理视图。
    #[arg(long)]
    expected_op: Option<g::OpId>,
    #[command(flatten)]
    activation: Activation,
}
#[derive(Args)]
pub(super) struct Discovery {
    #[command(flatten)]
    policy: Version,
    #[arg(long,value_parser=visibility,value_name="on-demand|list-allowed|shared-directory")]
    visibility: g::DiscoveryVisibility,
    #[arg(long,value_parser=selector)]
    audience: Selector,
    #[arg(long,value_parser=selector)]
    targets: Selector,
    /// 字段掩码：成员 1、服务 2、候选 4、转发 8。
    #[arg(long,value_parser=clap::value_parser!(u8).range(..=15))]
    fields: u8,
    #[arg(long,value_parser=dht,value_name="off|lookup|announce")]
    dht: g::DhtMode,
    #[command(flatten)]
    activation: Activation,
}
#[derive(Args)]
struct Limits {
    #[arg(long,value_parser=clap::value_parser!(u16).range(1..))]
    max_circuits: u16,
    #[arg(long)]
    max_pending: u16,
    #[arg(long,value_parser=clap::value_parser!(u32).range(1..))]
    max_queued_bytes: u32,
    #[arg(long,value_parser=clap::value_parser!(u32).range(1..))]
    max_bytes_per_sec: u32,
    #[command(flatten)]
    activation: Activation,
}
#[derive(Args)]
pub(super) struct Relay {
    #[command(flatten)]
    policy: Version,
    #[arg(long,value_parser=role,value_name="borrow|provide")]
    role: g::RelayPolicyRole,
    /// 借用成员；提供方须指定 all:future。
    #[arg(long,value_parser=selector)]
    members: Selector,
    #[arg(long,value_parser=selector)]
    providers: Selector,
    #[command(flatten)]
    limits: Limits,
}
#[derive(Args)]
pub(super) struct Resources {
    #[command(flatten)]
    policy: Version,
    #[arg(long)]
    access_forward: bool,
    #[arg(long)]
    relay_forward: bool,
    #[arg(long,value_parser=clap::value_parser!(u16).range(1..))]
    max_sessions: u16,
    #[command(flatten)]
    limits: Limits,
}
#[derive(Args)]
pub(super) struct Proposal<T: Args> {
    #[command(flatten)]
    signed: Signed,
    #[command(flatten)]
    input: T,
}
#[derive(Subcommand)]
pub(super) enum Policy {
    /// 设置本地跨网关系。
    PutRelation(Proposal<Relation>),
    /// 设置发现策略；目录可见不代表访问授权。
    PutDiscovery(Proposal<Discovery>),
    /// 设置本地跨网访问规则。已建立连接的匹配回复不等于允许反向发起；对端须独立授权。
    PutAccess(Proposal<access::Put>),
    /// 移除本地跨网访问规则。
    RemoveAccess(Proposal<access::Remove>),
    /// 设置跨网中继策略。
    #[command(name = "put-relay-policy")]
    PutRelay(Proposal<Relay>),
    /// 设置跨网资源策略。
    PutResources(Proposal<Resources>),
}

#[derive(Clone, Copy)]
enum Key {
    Relation(bee_core::NetworkId, [u8; 32]),
    Discovery,
    Access(g::RuleId),
    Relay(g::RelayPolicyRole),
    Resources,
}
struct Request {
    previous_enabled: bool,
    key: Key,
    relation: Option<g::PeeringRelationId>,
    expected: Option<g::OpId>,
    version: Option<u64>,
}
impl Request {
    fn policy(key: Key, policy: &Version) -> Self {
        Self {
            previous_enabled: false,
            key,
            relation: policy.target.relation,
            expected: policy.target.expected_op,
            version: policy.version,
        }
    }
    fn resolve(
        mut self,
        head: &bee::GovernanceHead,
        policies: &bee_core::network_config::PolicySet,
        remove: bool,
    ) -> Result<Self> {
        let mut unique = None;
        let mut ambiguous = false;
        let mut current = None;
        let mut version = None;
        let mut deleted = false;
        if let Key::Relation(network, root) = self.key {
            self.relation = Some(
                g::PeeringRelationId::derive(head.network, &head.governance_public, network, &root)
                    .map_err(|_| bad())?,
            );
        }
        if let Key::Access(rule) = self.key
            && let Some(&(relation, floor)) = policies.removed_access.get(&rule)
        {
            self.bind(relation)?;
            current = Some(policies.access_operation(rule).ok_or_else(CliError::bad_response)?);
            version = Some(floor);
            deleted = true;
        }
        for action in policies.actions() {
            match (self.key, action) {
                (_, Action::PutPeeringRelation(v)) => {
                    let id = v
                        .id(head.network, head.governance_public)
                        .map_err(|_| CliError::bad_response())?;
                    ambiguous |= unique.is_some_and(|old| old != id);
                    unique = Some(id);
                }
                (Key::Access(rule), Action::PutPeeringAccessRule(v)) if v.rule == rule => self.bind(v.relation)?,
                _ => {}
            }
        }
        if self.relation.is_none() && !ambiguous {
            self.relation = unique;
        }
        let id = self
            .relation
            .ok_or_else(|| CliError::bad_arguments("PEERING_RELATION_REQUIRED: --relation HEX"))?;
        for action in policies.actions() {
            let (v, enabled) = match (self.key, action) {
                (Key::Relation(network, root), Action::PutPeeringRelation(p))
                    if p.remote_network == network && p.remote_root == root =>
                {
                    (p.generation, p.enabled)
                }
                (Key::Discovery, Action::PutPeeringDiscovery(p)) if p.relation == id => (p.version, p.enabled),
                (Key::Access(rule), Action::PutPeeringAccessRule(p)) if p.rule == rule => (p.version, false),
                (Key::Relay(role), Action::PutPeeringRelayPolicy(p)) if p.relation == id && p.role == role => {
                    (p.version, p.enabled)
                }
                (Key::Resources, Action::PutPeeringResources(p)) if p.relation == id => (p.version, p.enabled),
                _ => continue,
            };
            if current.is_some() {
                return Err(CliError::bad_response());
            }
            self.previous_enabled = enabled;
            current = Some(policies.operation(action).map_err(|_| CliError::bad_response())?);
            version = Some(v);
        }
        if let Key::Access(rule) = self.key
            && current.is_none()
            && policies.access_operation(rule).is_some()
        {
            return Err(CliError::precondition("PEERING_VERSION_UNAVAILABLE"));
        }
        let expected = current.unwrap_or(g::OpId::NONE);
        if self.expected.is_some_and(|op| op != expected) || remove && (deleted || current.is_none()) {
            return Err(CliError::precondition("PEERING_VERSION_CONFLICT"));
        }
        self.expected = Some(expected);
        if !remove && self.version.is_none() {
            self.version = Some(
                version
                    .unwrap_or(0u64)
                    .checked_add(1)
                    .ok_or_else(|| CliError::precondition("PEERING_VERSION_EXHAUSTED"))?,
            );
        }
        Ok(self)
    }
    fn bind(&mut self, id: g::PeeringRelationId) -> Result<()> {
        if self.relation.is_some_and(|existing| existing != id) {
            return Err(CliError::precondition("PEERING_RULE_RELATION_MISMATCH"));
        }
        self.relation = Some(id);
        Ok(())
    }
}
enum Input {
    Relation(Relation),
    Discovery(Discovery),
    Access(access::Put),
    Remove(access::Remove),
    Relay(Relay),
    Resources(Resources),
}
impl Policy {
    fn split(self) -> (Signed, Input) {
        match self {
            Self::PutRelation(v) => (v.signed, Input::Relation(v.input)),
            Self::PutDiscovery(v) => (v.signed, Input::Discovery(v.input)),
            Self::PutAccess(v) => (v.signed, Input::Access(v.input)),
            Self::RemoveAccess(v) => (v.signed, Input::Remove(v.input)),
            Self::PutRelay(v) => (v.signed, Input::Relay(v.input)),
            Self::PutResources(v) => (v.signed, Input::Resources(v.input)),
        }
    }
    pub(super) fn run(self) -> anyhow::Result<()> {
        let (signed, input) = self.split();
        let request = input.request()?;
        let remove = matches!(input, Input::Remove(_));
        let explicit = match &input {
            Input::Relation(v) => v.activation.explicit(),
            Input::Discovery(v) => v.activation.explicit(),
            Input::Relay(v) => v.limits.activation.explicit(),
            Input::Resources(v) => v.limits.activation.explicit(),
            Input::Access(_) | Input::Remove(_) => true,
        };
        if (explicit || request.expected == Some(g::OpId::NONE))
            && request.expected.is_some()
            && (remove || request.version.is_some())
            && (request.relation.is_some() || matches!(input, Input::Relation(_)))
        {
            return signed.execute(input.action(request)?);
        }
        signed.execute_with(move |client, head| {
            let policies = client.rpc.peering().policies_at(head)?;
            Ok(input.action(request.resolve(head, &policies, remove)?)?)
        })
    }
}
impl Input {
    fn request(&self) -> Result<Request> {
        Ok(match self {
            Self::Relation(v) => {
                if v.not_before >= v.expires {
                    return Err(CliError::bad_arguments("INVALID_PEERING_LIFETIME"));
                }
                Request {
                    previous_enabled: false,
                    key: Key::Relation(v.remote_network, v.remote_root),
                    relation: None,
                    expected: v.expected_op,
                    version: v.generation,
                }
            }
            Self::Discovery(v) => Request::policy(Key::Discovery, &v.policy),
            Self::Access(v) => {
                v.validate()?;
                Request::policy(Key::Access(v.rule), &v.policy)
            }
            Self::Remove(v) => Request {
                previous_enabled: false,
                key: Key::Access(v.rule),
                relation: v.target.relation,
                expected: v.target.expected_op,
                version: None,
            },
            Self::Relay(v) => {
                if v.role == g::RelayPolicyRole::Provide
                    && !matches!(
                        v.members,
                        Selector::Dynamic {
                            group: None,
                            include_future: true
                        }
                    )
                {
                    return Err(CliError::bad_arguments("PEERING_PROVIDER_REQUIRES_ALL_FUTURE"));
                }
                Request::policy(Key::Relay(v.role), &v.policy)
            }
            Self::Resources(v) => Request::policy(Key::Resources, &v.policy),
        })
    }
    fn action(self, r: Request) -> Result<Action> {
        let expected_op = r.expected.ok_or_else(bad)?;
        let relation = || r.relation.ok_or_else(bad);
        let version = || r.version.ok_or_else(bad);
        let action = match self {
            Self::Relation(v) => Action::PutPeeringRelation(g::PeeringRelation {
                remote_network: v.remote_network,
                remote_root: v.remote_root,
                generation: version()?,
                not_before: v.not_before,
                expires: v.expires,
                expected_op,
                enabled: v.activation.resolve(r.previous_enabled),
            }),
            Self::Discovery(v) => Action::PutPeeringDiscovery(g::PeeringDiscoveryPolicy {
                relation: relation()?,
                expected_op,
                version: version()?,
                visibility: v.visibility,
                audience: v.audience,
                targets: v.targets,
                fields: v.fields,
                dht: v.dht,
                valid_until: v.policy.expires,
                enabled: v.activation.resolve(r.previous_enabled),
            }),
            Self::Access(v) => v.action(relation()?, expected_op, version()?)?,
            Self::Remove(v) => Action::RemovePeeringAccessRule(g::RemovePeeringAccessRule {
                relation: relation()?,
                rule: v.rule,
                expected_op,
            }),
            Self::Relay(v) => Action::PutPeeringRelayPolicy(g::PeeringRelayPolicy {
                relation: relation()?,
                expected_op,
                version: version()?,
                role: v.role,
                members: v.members,
                providers: v.providers,
                max_circuits: v.limits.max_circuits,
                max_pending: v.limits.max_pending,
                max_queued_bytes: v.limits.max_queued_bytes,
                max_bytes_per_sec: v.limits.max_bytes_per_sec,
                valid_until: v.policy.expires,
                enabled: v.limits.activation.resolve(r.previous_enabled),
            }),
            Self::Resources(v) => Action::PutPeeringResources(g::PeeringResourcesPolicy {
                relation: relation()?,
                expected_op,
                version: version()?,
                access_forward: v.access_forward,
                relay_forward: v.relay_forward,
                max_sessions: v.max_sessions,
                max_circuits: v.limits.max_circuits,
                max_pending: v.limits.max_pending,
                max_queued_bytes: v.limits.max_queued_bytes,
                max_bytes_per_sec: v.limits.max_bytes_per_sec,
                valid_until: v.policy.expires,
                enabled: v.limits.activation.resolve(r.previous_enabled),
            }),
        };
        action.encode().map_err(|_| bad())?;
        Ok(action)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn management_peering_commands_parse_all_actions() {
        let relation = "01".repeat(32);
        let expected = "00".repeat(32);
        let rule = "02".repeat(16);
        let remote_network = "03".repeat(6);
        let remote_root = "04".repeat(32);
        let cases: Vec<(&str, Vec<(&str, &str)>)> = vec![
            (
                "put-relation",
                vec![
                    ("--remote-network", &remote_network),
                    ("--remote-root", &remote_root),
                    ("--generation", "1"),
                    ("--not-before", "10"),
                    ("--expires", "never"),
                    ("--expected-op", &expected),
                ],
            ),
            (
                "put-discovery",
                vec![
                    ("--relation", &relation),
                    ("--version", "1"),
                    ("--visibility", "list-allowed"),
                    ("--audience", "group:42:future"),
                    ("--targets", "all"),
                    ("--fields", "3"),
                    ("--dht", "announce"),
                    ("--expires", "700"),
                    ("--expected-op", &expected),
                ],
            ),
            (
                "put-access",
                vec![
                    ("--relation", &relation),
                    ("--rule", &rule),
                    ("--direction", "local-to-remote"),
                    ("--effect", "allow"),
                    ("--subject", "all"),
                    ("--target", "group:42:future"),
                    ("--source", "10.0.0.0/8"),
                    ("--destination-ports", "80-443"),
                    ("--protocol", "6"),
                    ("--version", "1"),
                    ("--expected-op", &expected),
                ],
            ),
            (
                "remove-access",
                vec![
                    ("--relation", &relation),
                    ("--rule", &rule),
                    ("--expected-op", &expected),
                ],
            ),
            (
                "put-relay-policy",
                vec![
                    ("--relation", &relation),
                    ("--role", "borrow"),
                    ("--version", "1"),
                    ("--members", "all"),
                    ("--providers", "group:42:future"),
                    ("--max-circuits", "10"),
                    ("--max-pending", "2"),
                    ("--max-queued-bytes", "1000"),
                    ("--max-bytes-per-sec", "2000"),
                    ("--expected-op", &expected),
                ],
            ),
            (
                "put-resources",
                vec![
                    ("--relation", &relation),
                    ("--version", "1"),
                    ("--max-sessions", "9"),
                    ("--max-circuits", "10"),
                    ("--max-pending", "2"),
                    ("--max-queued-bytes", "1000"),
                    ("--max-bytes-per-sec", "2000"),
                    ("--expected-op", &expected),
                ],
            ),
        ];
        for (command, options) in cases {
            let mut argv = vec!["peering", command, "--signer", "identity", "--enabled"];
            if command == "put-access" || command == "remove-access" {
                argv.pop();
            }
            if command == "put-resources" {
                argv.push("--access-forward");
            }
            for (name, value) in options {
                argv.extend([name, value]);
            }
            let matches = crate::cli::peering::command().try_get_matches_from(argv).unwrap();
            let cmd = <Policy as clap::FromArgMatches>::from_arg_matches(&matches).unwrap();
            let (signed, input) = cmd.split();
            assert!(signed.connection.admin_key.is_none());
            let request = input.request().unwrap();
            let parsed = input.action(request).unwrap();
            match parsed {
                Action::PutPeeringRelation(v) => {
                    assert!(v.enabled);
                    assert_eq!(v.expires, g::PERMANENT);
                }
                Action::PutPeeringDiscovery(v) => {
                    assert_eq!(v.valid_until, 700);
                    assert_eq!(v.audience, selector("group:42:future").unwrap());
                    assert_eq!(v.targets, selector("all").unwrap());
                    assert_eq!(v.dht, g::DhtMode::Announce);
                }
                Action::PutPeeringAccessRule(v) => {
                    assert_eq!(v.source_ports, PortRange::ANY);
                    assert_eq!(v.destination_ports, PortRange { start: 80, end: 443 });
                    assert!(v.destination.is_none());
                }
                Action::RemovePeeringAccessRule(v) => assert_eq!(v.rule, rule.parse().unwrap()),
                Action::PutPeeringRelayPolicy(v) => assert_eq!(v.max_pending, 2),
                Action::PutPeeringResources(v) => {
                    assert!(v.access_forward);
                    assert!(!v.relay_forward);
                }
                _ => panic!("wrong action"),
            }
        }
    }

    #[test]
    fn management_peering_selectors_and_ranges() {
        assert_eq!(
            selector("group:42:future").unwrap(),
            Selector::Dynamic {
                group: Some(42),
                include_future: true
            }
        );
        assert_eq!(
            selector("all").unwrap(),
            Selector::Dynamic {
                group: None,
                include_future: false
            }
        );
        assert_eq!(
            selector(&format!("node:{}", "ab".repeat(32))).unwrap(),
            Selector::Fixed([0xab; 32])
        );
        for value in ["group:0", "all:no", "group:3:future:extra", "node:00"] {
            assert!(selector(value).is_err(), "{value}");
        }
        assert_eq!(ports("80").unwrap(), PortRange { start: 80, end: 80 });
        assert_eq!(ports("80-443").unwrap(), PortRange { start: 80, end: 443 });
        assert!(ports("443-80").is_err());
        assert!(prefix("10.0.0.1/24").is_err());
    }
}
