//! 构造并签署治理操作，支持单项修改和网络配置应用。
use super::{Args, Result, bad, client::Client, number, timeout};
use crate::cli::error::CliError;
use anyhow::Context;
use bee::{CommitId, GovernanceHead, Method, OperationState, OperationStatus, Submission};
use bee_core::{
    firewall::Direction,
    identity::Identity,
    management::{self as gov, Action, Op, OpId, OperationClaims, PERMANENT},
    membership::TicketClaims,
    network_config::{Cidr, PacketAclSpec, PacketPorts, PacketProtocol},
};
use bee_local_config::journal::Journal;
use bee_node::management_rpc::{PrefixName, decode, hex, signing_input_base64};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

fn term(value: Option<&str>) -> Result<u64> {
    match value {
        None | Some("permanent") => Ok(PERMANENT),
        Some(value) => number(value),
    }
}
struct SigningOptions<'a> {
    signer: &'a str,
    proof: OpId,
    wait: bool,
    wait_materialized: bool,
    timeout: u32,
}
impl<'a> SigningOptions<'a> {
    fn parse(args: &mut Args<'a>) -> Result<Self> {
        let signer = args.get("--signer")?;
        let proof = args
            .take("--proof")
            .map(str::parse::<OpId>)
            .transpose()?
            .unwrap_or(OpId::NONE);
        let wait_materialized = args.flag("--wait-materialized");
        let wait = args.flag("--wait") || wait_materialized;
        let timeout = timeout(args)?;
        Ok(Self {
            signer,
            proof,
            wait,
            wait_materialized,
            timeout,
        })
    }
    fn open(self, client: &Client) -> Result<Writer> {
        let author = bee_local_config::identity::load(Path::new(self.signer))?;
        if client.rpc.admin_public_key().is_some_and(|key| key != author.public()) {
            return Err(CliError::precondition("MANAGEMENT_SIGNER_ADMIN_MISMATCH"));
        }
        let head = client.author_head(&author, &self.proof)?;
        let network = head.network;
        let epoch = head.epoch;
        if self.proof == OpId::NONE && author.public() != head.governance_public {
            return Err(CliError::precondition("委托签名需要指定 --proof OP_ID"));
        }
        let journal_path = format!("{}.bee-{}-{epoch}.sequence", self.signer, hex(&network));
        let journal = Journal::open(Path::new(&journal_path), network, author.id())?;
        Ok(Writer {
            author,
            head,
            journal,
            proof: self.proof,
            wait: self.wait,
            wait_materialized: self.wait_materialized,
            timeout: self.timeout,
        })
    }
}
struct Writer {
    author: Identity,
    head: GovernanceHead,
    journal: Journal,
    proof: OpId,
    wait: bool,
    wait_materialized: bool,
    timeout: u32,
}

pub(super) enum SubmitOutcome {
    Submission {
        submission: Submission,
        external_root_required: bool,
    },
    Status(Box<OperationStatus>),
}

impl SubmitOutcome {
    pub(super) fn committed(&self) -> bool {
        match self {
            Self::Submission { submission, .. } => submission.committed(),
            Self::Status(status) => status.committed,
        }
    }

    pub(super) fn state(&self) -> OperationState {
        match self {
            Self::Submission { submission, .. } => submission.state(),
            Self::Status(status) => status.state,
        }
    }

    pub(super) fn commit_id(&self) -> Option<CommitId> {
        match self {
            Self::Submission {
                submission: Submission::Status(status),
                ..
            } => status.commit.map(|commit| commit.commit_id),
            Self::Submission {
                submission: Submission::Queued(_),
                ..
            } => None,
            Self::Status(status) => status.commit.map(|commit| commit.commit_id),
        }
    }

    pub(super) fn op_id(&self) -> OpId {
        match self {
            Self::Submission { submission, .. } => submission.op_id(),
            Self::Status(status) => status.op_id,
        }
    }

    pub(super) fn materialized(&self) -> Option<bool> {
        match self {
            Self::Submission {
                submission: Submission::Status(status),
                ..
            }
            | Self::Status(status) => Some(status.materialized),
            Self::Submission {
                submission: Submission::Queued(_),
                ..
            } => None,
        }
    }

    pub(super) fn business_materialized(&self) -> Option<bool> {
        match self {
            Self::Submission {
                submission: Submission::Status(status),
                ..
            }
            | Self::Status(status) => Some(status.business_materialized),
            Self::Submission {
                submission: Submission::Queued(_),
                ..
            } => None,
        }
    }

    fn value(&self) -> Result<Value> {
        match self {
            Self::Submission {
                submission,
                external_root_required,
            } => {
                let mut value = Client::value(submission)?;
                if *external_root_required {
                    value["external_root_required"] = json!(true);
                }
                Ok(value)
            }
            Self::Status(status) => Client::value(status.as_ref()),
        }
    }
}
impl Writer {
    fn submit(
        &mut self,
        client: &Client,
        method: Method,
        action: Action,
        wait: bool,
    ) -> anyhow::Result<(OpId, SubmitOutcome)> {
        let issued = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| CliError::precondition("CLOCK_UNAVAILABLE"))?
            .as_secs();
        let mut parents = BTreeSet::new();
        if self.proof != OpId::NONE {
            parents.insert(self.proof);
        }
        match &action {
            Action::RevokeCapability(revoke) => {
                parents.insert(revoke.grant);
            }
            Action::RemoveAclRule(remove) => {
                parents.insert(remove.expected);
            }
            Action::RemovePacketAclRule(remove) => {
                parents.insert(remove.expected);
            }
            Action::PutFirewallRule(put) if put.expected_op != OpId::NONE => {
                parents.insert(put.expected_op);
            }
            Action::RemoveFirewallRule(remove) if remove.expected_op != OpId::NONE => {
                parents.insert(remove.expected_op);
            }
            Action::PutPeeringRelation(relation) if relation.expected_op != OpId::NONE => {
                parents.insert(relation.expected_op);
            }
            Action::PutPeeringDiscovery(policy) if policy.expected_op != OpId::NONE => {
                parents.insert(policy.expected_op);
            }
            Action::PutPeeringAccessRule(rule) if rule.expected_op != OpId::NONE => {
                parents.insert(rule.expected_op);
            }
            Action::RemovePeeringAccessRule(remove) if remove.expected_op != OpId::NONE => {
                parents.insert(remove.expected_op);
            }
            Action::PutPeeringRelayPolicy(policy) if policy.expected_op != OpId::NONE => {
                parents.insert(policy.expected_op);
            }
            Action::PutPeeringResources(policy) if policy.expected_op != OpId::NONE => {
                parents.insert(policy.expected_op);
            }
            _ => {}
        }
        let claims = OperationClaims {
            network: self.head.network,
            epoch: self.head.epoch,
            author_seq: self
                .journal
                .reserve_at_least(self.head.next_author_seq.ok_or_else(CliError::bad_response)?)?,
            issued,
            expires: PERMANENT,
            capability_proof: self.proof,
            parents: parents.into_iter().collect(),
        };
        let mut op = Op {
            claims,
            author_public: self.author.public(),
            action,
            signature: [0; 64],
        };
        let prepared = if method == Method::ManagementSubmitOp {
            Some(client.rpc.governance().prepare(&op)?)
        } else {
            None
        };
        let input = op.signing_input()?;
        if let Some(prepared) = &prepared
            && prepared.signing_input_base64 != signing_input_base64(&input)
        {
            return Err(CliError::precondition("MANAGEMENT_SIGNING_INPUT_MISMATCH").into());
        }
        op.signature = self.author.sign(&input);
        let id = op.id()?;
        let submission = match method {
            Method::ManagementSubmitOp => client.rpc.governance().submit(
                &op,
                prepared.as_ref().map(|prepared| prepared.prepare_token.as_str()),
                None,
            ),
            Method::MembersAdd => client.rpc.members().add(&op, None),
            Method::MembersRemove => client.rpc.members().remove(&op, None),
            _ => return Err(bad().into()),
        };
        // 提交失败时附上操作 ID，便于按 ID 查询是否已生效。
        let submission = submission.map_err(CliError::from).context(format!(" (OpId {id})"))?;
        let external_root_required = !self.has_root() && !submission.committed();
        if external_root_required {
            eprintln!("提案 {id} 已排队，等待外部治理根节点提交。");
        }
        let outcome = if wait {
            SubmitOutcome::Status(Box::new(client.wait(id, self.timeout, self.wait_materialized)?))
        } else {
            SubmitOutcome::Submission {
                submission,
                external_root_required,
            }
        };
        Ok((id, outcome))
    }
    fn has_root(&self) -> bool {
        self.head.local_root
    }
}

/// 复用配置文件和管理协议的字段解析规则。
fn field<T: serde::de::DeserializeOwned>(text: &str) -> Result<T> {
    T::deserialize(serde::de::value::StrDeserializer::<serde::de::value::Error>::new(text)).map_err(|_| bad())
}

fn packet_ports(text: &str) -> Result<PacketPorts> {
    match text.parse::<u16>() {
        Ok(port) => PacketPorts::new(port, port).map_err(|_| bad()),
        Err(_) => field(text),
    }
}

fn packet_action(args: &mut Args<'_>) -> Result<Action> {
    let proto = args.get("--proto")?;
    let spec = PacketAclSpec {
        rule: args.get("--rule")?.parse()?,
        priority: number(args.get("--priority")?)?,
        src: field(args.get("--src")?)?,
        dst: field(args.get("--dst")?)?,
        proto: match proto.parse::<u8>() {
            Ok(n) => PacketProtocol::Other(n),
            Err(_) => PacketProtocol::Named(field(proto)?),
        },
        effect: effect(args)?,
        valid_until: term(args.take("--valid-until"))?,
        src_ports: args.take("--src-ports").map(packet_ports).transpose()?,
        dst_ports: args.take("--dst-ports").map(packet_ports).transpose()?,
    };
    spec.validate().map_err(|_| bad())?;
    Ok(Action::PutPacketAclRule((&spec).into()))
}

fn capability_action(args: &mut Args<'_>, grant: bool) -> Result<Action> {
    let action = if grant {
        let subject = gov::PrincipalId(decode(args.get("--principal")?).map_err(|_| bad())?);
        let mask = number(args.get("--mask")?)?;
        let network = args.flag("--scope-network");
        let resource = args.take("--scope-resource");
        let scope = match (network, resource) {
            (true, None) => gov::Scope::Network,
            (false, Some(resource)) => gov::Scope::Resource(resource.parse()?),
            _ => return Err(bad()),
        };
        let not_before = match args.take("--not-before") {
            Some(value) => number(value)?,
            None => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| CliError::precondition("CLOCK_UNAVAILABLE"))?
                .as_secs(),
        };
        let expires = match args.take("--expires") {
            None | Some("never") => PERMANENT,
            Some(value) => number(value)?,
        };
        Action::GrantCapability(gov::GrantCapability {
            subject,
            mask,
            scope,
            not_before,
            expires,
        })
    } else {
        Action::RevokeCapability(gov::RevokeCapability {
            grant: args.get("--capability")?.parse()?,
        })
    };
    action.encode().map_err(|_| bad())?;
    Ok(action)
}

fn firewall_ports(value: Option<&str>) -> Result<(u16, u16)> {
    let Some(value) = value else {
        return Ok((0, 0));
    };
    let (first, last) = value.split_once('-').unwrap_or((value, value));
    Ok((number(first)?, number(last)?))
}

fn existing_op(text: &str) -> Result<OpId> {
    let op: OpId = text.parse()?;
    if op == OpId::NONE {
        return Err(bad());
    }
    Ok(op)
}

fn firewall_action(args: &mut Args<'_>, remove: bool, head: &GovernanceHead) -> Result<Action> {
    let members = args.flag("--members");
    let member_context = bee_core::SessionScope::Member(head.network).bytes();
    let context = if members {
        member_context
    } else {
        let context = decode(args.get("--context")?).map_err(|_| bad())?;
        if context == member_context {
            return Err(bad());
        }
        context
    };
    if remove {
        let action = Action::RemoveFirewallRule(gov::RemoveFirewallRule {
            context,
            rule: args.get("--rule")?.parse()?,
            expected_op: existing_op(args.get("--expected-op")?)?,
        });
        action.encode().map_err(|_| bad())?;
        return Ok(action);
    }
    let (rule, expected_op) = match (args.flag("--new-rule"), args.take("--rule"), args.take("--expected-op")) {
        (true, None, None) => (gov::RuleId::try_from(bee_core::random::<16>()?)?, OpId::NONE),
        (false, Some(rule), Some(expected)) => (rule.parse()?, existing_op(expected)?),
        _ => return Err(bad()),
    };
    let src = bee_core::routing::CidrPrefix::from(field::<PrefixName>(args.get("--source")?)?);
    let dst = field::<PrefixName>(args.get("--destination")?)?.into();
    let ipv4 = src.addr().is_ipv4();
    let (protocol, icmp_type) = match args.get("--protocol")? {
        "tcp" => (6, 0),
        "udp" => (17, 0),
        "icmp" | "icmp-echo" if ipv4 => (1, 8),
        "icmp" | "icmp-echo" => (58, 128),
        _ => return Err(bad()),
    };
    let direction = match (members, args.take("--direction")) {
        (true, None) | (false, Some("local-to-remote")) => Direction::LocalToRemote,
        (false, Some("remote-to-local")) => Direction::RemoteToLocal,
        _ => return Err(bad()),
    };
    let src_ports = firewall_ports(args.take("--source-ports"))?;
    let dst_ports = firewall_ports(args.take("--destination-ports"))?;
    let permanent = args.flag("--permanent");
    let ttl = args.take("--ttl");
    let until = match (permanent, ttl) {
        (true, None) => PERMANENT,
        (false, Some(ttl)) => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| CliError::precondition("CLOCK_UNAVAILABLE"))?
            .as_secs()
            .checked_add(number::<u64>(ttl)?)
            .ok_or_else(bad)?,
        _ => return Err(bad()),
    };
    let action = Action::PutFirewallRule(gov::PutFirewallRule {
        expected_op,
        rule: gov::FirewallRule {
            context,
            rule,
            priority: number(args.get("--priority")?)?,
            init_direction: direction,
            src,
            dst,
            protocol,
            src_ports,
            dst_ports,
            icmp_type,
            icmp_code: 0,
            effect: effect(args)?,
            valid_until: until,
        },
    });
    action.encode().map_err(|_| bad())?;
    Ok(action)
}

fn realm(args: &mut Args<'_>, head: &GovernanceHead) -> Result<gov::RealmId> {
    match args.take("--realm") {
        Some(id) => Ok(id.parse()?),
        None => Ok(head.realm.ok_or_else(CliError::bad_response)?),
    }
}

fn effect(args: &mut Args<'_>) -> Result<gov::Effect> {
    match args.get("--effect")? {
        "allow" => Ok(gov::Effect::Allow),
        "deny" => Ok(gov::Effect::Deny),
        _ => Err(bad()),
    }
}

fn governance_action(client: &Client, args: &mut Args<'_>, words: &[&str], head: &GovernanceHead) -> Result<Action> {
    let action = match words {
        ["firewall", "set"] => return firewall_action(args, false, head),
        ["firewall", "remove"] => return firewall_action(args, true, head),
        [
            "peering",
            command @ ("put-relation" | "put-discovery" | "put-access" | "remove-access" | "put-relay-policy"
            | "put-resources"),
        ] => {
            return super::peering_policy::action(command, args);
        }
        ["acl", "set-default"] => Action::SetNodeDefault(effect(args)?),
        ["acl", "put"] => Action::PutAclRule(gov::PutAclRule {
            rule: args.get("--rule")?.parse()?,
            subject: decode(args.get("--subject")?).map_err(|_| bad())?,
            resource: args.get("--resource")?.parse()?,
            effect: effect(args)?,
            valid_until: term(args.take("--valid-until"))?,
        }),
        ["acl", "put-packet"] => return packet_action(args),
        ["acl", action @ ("remove" | "remove-packet")] => {
            let rule = args.get("--rule")?;
            let rule_id = rule.parse()?;
            let packet = *action == "remove-packet";
            let expected = match args.take("--expected") {
                Some(id) => id.parse()?,
                None => {
                    let rules = client.rpc.acl().rules()?;
                    rules
                        .items
                        .iter()
                        .find_map(|row| match (packet, row) {
                            (true, bee::AclRuleRecord::Packet(row)) if row.rule.rule == rule_id => Some(row.op),
                            (false, bee::AclRuleRecord::Node(row)) if row.rule == rule_id => Some(row.op),
                            _ => None,
                        })
                        .ok_or_else(|| CliError::precondition("ACL_RULE_NOT_FOUND"))?
                }
            };
            if packet {
                Action::RemovePacketAclRule(gov::RemovePacketAclRule {
                    rule: rule_id,
                    expected,
                })
            } else {
                Action::RemoveAclRule(gov::RemoveAclRule {
                    rule: rule_id,
                    expected,
                })
            }
        }
        ["ipam", "set-pool"] => {
            let cidr: Cidr = number(args.get("--cidr")?)?;
            Action::SetIpPool(gov::SetIpPool {
                pool: args.get("--pool")?.parse()?,
                realm: realm(args, head)?,
                address: cidr.address(),
                prefix_len: cidr.prefix_len(),
                kind: match args.take("--kind") {
                    None | Some("member") => gov::PoolKind::Member,
                    Some("guest") => gov::PoolKind::Guest,
                    _ => return Err(bad()),
                },
                lease_secs: number(args.get("--lease-secs")?)?,
            })
        }
        ["ipam", "reserve"] => {
            let text = args.take("--generation").unwrap_or("1");
            let generation: u64 = number(text)?;
            if generation.to_string() != text {
                return Err(bad());
            }
            Action::ReserveAddress(gov::ReserveAddress {
                claim: args.get("--claim")?.parse()?,
                realm: realm(args, head)?,
                pool: args.get("--pool")?.parse()?,
                node: decode(args.get("--node-id")?).map_err(|_| bad())?,
                address: args.get("--address")?.parse().map_err(|_| bad())?,
                kind: gov::AddressClaimKind::Static,
                generation,
                valid_until: term(args.take("--valid-until"))?,
            })
        }
        ["ipam", "release"] => Action::ReleaseAddress(gov::ReleaseAddress {
            claim: args.get("--claim")?.parse()?,
        }),
        ["guest", "set-address"] => {
            let guest_public = decode(args.get("--guest-public")?).map_err(|_| bad())?;
            if guest_public == [0; 32] {
                return Err(bad());
            }
            let text = args.take("--generation").unwrap_or("1");
            let generation: u64 = number(text)?;
            if generation.to_string() != text || generation == 0 {
                return Err(bad());
            }
            Action::SetGuestAddress(gov::SetGuestAddress {
                claim: args.get("--claim")?.parse()?,
                realm: realm(args, head)?,
                pool: args.get("--pool")?.parse()?,
                guest_public,
                guest_address: args
                    .take("--address")
                    .map(|value| value.parse().map_err(|_| bad()))
                    .transpose()?,
                generation,
                valid_until: term(args.take("--valid-until"))?,
            })
        }
        ["guest", "remove-address"] => Action::ReleaseAddress(gov::ReleaseAddress {
            claim: args.get("--claim")?.parse()?,
        }),
        ["connectivity", "set"] => Action::SetConnectivityPolicy(gov::SetConnectivityPolicy {
            node: decode(args.get("--node-id")?).map_err(|_| bad())?,
            mapping_allow: args.get("--mapping")?.parse().map_err(|_| bad())?,
            dht_allow: match args.get("--dht")? {
                "off" => gov::DhtMode::Off,
                "lookup" => gov::DhtMode::Lookup,
                "announce" => gov::DhtMode::Announce,
                _ => return Err(bad()),
            },
        }),
        _ => return Err(bad()),
    };
    Ok(action)
}

pub(super) fn write_network(client: &Client, args: &mut Args<'_>, file: &str) -> anyhow::Result<()> {
    let signing = SigningOptions::parse(args)?;
    args.finish()?;
    let (plan, view) = client.plan(Path::new(file))?;
    if plan.actions.is_empty() {
        if !client.json {
            super::display::network_apply(&plan.summary, &[])?;
            return Ok(());
        }
        return client.output(&json!({"state":"unchanged","operations":[],"summary":plan.summary}));
    }
    let mut writer = signing.open(client)?;
    if writer.head.digest != view.digest || writer.head.commit_id != view.head_id {
        return Err(CliError::precondition("STALE_VERSION").into());
    }
    if plan.actions.len() > 1 && !writer.has_root() && !writer.wait {
        return Err(CliError::precondition("由外部治理根节点提交多项变更时，请指定 --wait").into());
    }
    let mut outcomes = Vec::new();
    let mut submitted = Vec::new();
    let result = (|| -> anyhow::Result<()> {
        let mut actions = plan.actions.into_iter().peekable();
        while let Some(action) = actions.next() {
            let more = actions.peek().is_some();
            let wait = writer.wait || more;
            let (id, outcome) = writer.submit(client, Method::ManagementSubmitOp, action, wait)?;
            submitted.push(id.to_string());
            if more {
                let head = client.author_head(&writer.author, &writer.proof)?;
                if head.commit_id != outcome.commit_id().ok_or_else(CliError::bad_response)? {
                    return Err(CliError::precondition(
                        "STALE_VERSION  已有其他提交改变了配置，请重新生成并核对变更计划。",
                    )
                    .into());
                }
                writer.head = head;
            }
            outcomes.push(outcome);
        }
        if client.json {
            let state = outcomes.last().map(SubmitOutcome::state);
            let operations: Vec<Value> = outcomes.iter().map(SubmitOutcome::value).collect::<Result<_>>()?;
            client.output_mutation(&json!({"state":state,"operations":operations,"summary":plan.summary}))
        } else {
            super::display::network_apply(&plan.summary, &outcomes)
                .map_err(|source| CliError::undelivered("MANAGEMENT_RESULT_UNDELIVERED", source))?;
            Ok(())
        }
    })();
    result.map_err(|error| {
        if submitted.is_empty() {
            error
        } else {
            error.context(format!(
                "。网络配置逐项提交，可能部分生效。已提交请求的操作 ID 为 {}",
                submitted.join(", ")
            ))
        }
    })
}
/// 先提交成员移除操作，再广播短期票据撤销。
pub(super) fn revoke_member(
    client: &Client,
    args: &mut Args<'_>,
    authority: [u8; 32],
    claims: TicketClaims,
) -> anyhow::Result<()> {
    let signing = SigningOptions::parse(args)?;
    let key = args.take("--key");
    if let Some(key) = key {
        super::client::request_key(key)?;
    }
    args.finish()?;
    let node = bee_core::identity::node_id(&claims.subject);
    let mut writer = signing.open(client)?;
    if claims.network != writer.head.network {
        return Err(bad().into());
    }
    let action = Action::RemoveMember(bee_core::management::RemoveMember { node });
    let governance = match writer.submit(client, Method::MembersRemove, action, true) {
        Ok((_, outcome)) if outcome.committed() => outcome.value()?,
        Ok(_) => return Err(CliError::bad_response().into()),
        Err(error) => {
            client.output_mutation(&json!({
                "governance":{"state":"not_confirmed","error":crate::cli::error::text(&error)},
                "ticket":{"state":"not_attempted"}
            }))?;
            return Err(error);
        }
    };
    match client.rpc.tickets().revoke(&authority, &claims, key) {
        Ok(ticket) if ticket.ticket.is_some() => {
            let ticket = Client::value(&ticket)?;
            client.output_mutation(&json!({"governance":governance,"ticket":ticket}))
        }
        Ok(ticket) => {
            let ticket = Client::value(&ticket)?;
            client.output_mutation(&json!({"governance":governance,"ticket":ticket}))?;
            Err(CliError::missing_artifact("ticket").into())
        }
        Err(error) => {
            let failure = CliError::from(error);
            client.output_mutation(&json!({
                "governance":governance,
                "ticket":{"state":"failed","error":failure.to_string()}
            }))?;
            Err(CliError::TicketRevocationFailed {
                source: Box::new(failure),
            }
            .into())
        }
    }
}

pub(super) fn mutate(client: &Client, args: &mut Args<'_>, words: &[&str]) -> anyhow::Result<()> {
    let signing = SigningOptions::parse(args)?;
    let local = match words {
        ["dns", command] => {
            let action = match *command {
                "set-domain" => Action::SetDnsDomain(args.get("--domain")?.to_owned()),
                "set-node" | "remove-node" => Action::SetNodeName {
                    node: decode(args.get("--node-id")?).map_err(|_| bad())?,
                    name: if *command == "set-node" {
                        Some(args.get("--name")?.to_owned())
                    } else {
                        None
                    },
                },
                "set-alias" | "remove-alias" => {
                    let name = args.get("--name")?.to_owned();
                    let target = if *command == "set-alias" {
                        match (args.take("--target"), args.take("--node-id")) {
                            (Some(target), None) => Some(target.to_owned()),
                            (None, Some(node)) => {
                                let node: [u8; 32] = decode(node).map_err(|_| bad())?;
                                if node == [0; 32] {
                                    return Err(bad().into());
                                }
                                Some(hex(&node[..8]))
                            }
                            _ => return Err(bad().into()),
                        }
                    } else {
                        None
                    };
                    Action::SetDnsAlias { name, target }
                }
                "set-service" | "remove-service" => Action::SetServiceName {
                    service: decode(args.get("--service")?).map_err(|_| bad())?,
                    name: if *command == "set-service" {
                        Some(args.get("--name")?.to_owned())
                    } else {
                        None
                    },
                },
                _ => return Err(bad().into()),
            };
            action.encode()?;
            Some((Method::ManagementSubmitOp, action))
        }
        ["governance", "grant-capability"] => Some((Method::ManagementSubmitOp, capability_action(args, true)?)),
        ["governance", "revoke-capability"] => Some((Method::ManagementSubmitOp, capability_action(args, false)?)),
        ["member", "add"] => Some((
            Method::MembersAdd,
            Action::AddMember(gov::AddMember {
                group: None,
                node: decode(args.get("--node-id")?).map_err(|_| bad())?,
                relay: args.flag("--relay"),
                data: args.flag("--data"),
                expires: term(args.take("--expires"))?,
            }),
        )),
        ["member", "remove"] => Some((
            Method::MembersRemove,
            Action::RemoveMember(gov::RemoveMember {
                node: decode(args.get("--node-id")?).map_err(|_| bad())?,
            }),
        )),
        _ => None,
    };
    let (mut writer, method, action) = if let Some((method, action)) = local {
        args.finish()?;
        (signing.open(client)?, method, action)
    } else {
        let writer = signing.open(client)?;
        let action = governance_action(client, args, words, &writer.head)?;
        args.finish()?;
        (writer, Method::ManagementSubmitOp, action)
    };
    if matches!(words, ["dns", _]) && writer.author.public() != writer.head.governance_public {
        return Err(CliError::precondition("MANAGEMENT_DNS_ROOT_REQUIRED").into());
    }
    let wait = writer.wait;
    let firewall_rule = match &action {
        Action::PutFirewallRule(put) => Some(put.rule.rule.to_string()),
        _ => None,
    };
    let submitted = writer.submit(client, method, action, wait);
    let (_, outcome) = match &firewall_rule {
        Some(rule) => submitted.context(format!("（规则 {rule}）"))?,
        None => submitted?,
    };
    let mut result = outcome.value()?;
    if let Some(rule) = firewall_rule {
        result["rule"] = json!(rule);
    }
    client.output_mutation(&result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bee_node::management_rpc::{ActionDto, OpDto, PrepareOp};

    fn action(arguments: &[&str], grant: bool) -> Result<Value> {
        let command = if grant { "grant-capability" } else { "revoke-capability" };
        let matches = super::super::commands::command()
            .try_get_matches_from(
                ["admin", "governance", command, "--signer", "identity"]
                    .into_iter()
                    .chain(arguments.iter().copied()),
            )
            .map_err(|_| bad())?;
        let mut args = Args::from_matches(matches.subcommand().unwrap().1.subcommand().unwrap().1);
        args.take("--signer");
        let action = capability_action(&mut args, grant)?;
        args.finish()?;
        Ok(serde_json::to_value(ActionDto::from(action)).unwrap())
    }

    #[test]
    fn capability_actions_use_existing_wire_shapes() {
        let subject = "11".repeat(32);
        let resource = "22".repeat(16);
        let grant = action(
            &[
                "--principal",
                &subject,
                "--mask",
                "4",
                "--scope-resource",
                &resource,
                "--not-before",
                "100",
                "--expires",
                "200",
            ],
            true,
        )
        .unwrap();
        assert_eq!(
            grant,
            json!({"type":"grant_capability", "subject":subject,
                "mask":4, "scope":{"kind":"resource", "resource_id":resource},
                "not_before":"100", "expires":"200"})
        );
        let grant_id = "33".repeat(32);
        assert_eq!(
            action(&["--capability", &grant_id], false).unwrap(),
            json!({"type":"revoke_capability", "grant":grant_id})
        );
    }

    #[test]
    fn prepared_and_signed_capability_keep_proof_and_wire_fields() {
        let subject = "11".repeat(32);
        let arguments = [
            "--signer".to_owned(),
            "identity".to_owned(),
            "--proof".to_owned(),
            "33".repeat(32),
            "--wait".to_owned(),
            "--timeout".to_owned(),
            "500".to_owned(),
            "--json".to_owned(),
            "--socket".to_owned(),
            "/unused/member.sock".to_owned(),
            "--principal".to_owned(),
            subject.clone(),
            "--mask".to_owned(),
            "4".to_owned(),
            "--scope-network".to_owned(),
            "--not-before".to_owned(),
            "100".to_owned(),
            "--expires".to_owned(),
            "200".to_owned(),
        ];
        let matches = super::super::commands::command()
            .try_get_matches_from(
                ["admin", "governance", "grant-capability"]
                    .into_iter()
                    .chain(arguments.iter().map(String::as_str)),
            )
            .unwrap();
        let mut args = Args::from_matches(matches.subcommand().unwrap().1.subcommand().unwrap().1);
        let client = args.client().unwrap();
        assert!(client.json);
        let signing = SigningOptions::parse(&mut args).unwrap();
        assert!(signing.wait);
        assert_eq!(signing.timeout, 500);
        let action = capability_action(&mut args, true).unwrap();
        args.finish().unwrap();
        let prepare = PrepareOp {
            claims: OperationClaims {
                network: [1; 6],
                epoch: 2,
                author_seq: 3,
                issued: 100,
                expires: PERMANENT,
                capability_proof: signing.proof,
                parents: vec![signing.proof],
            }
            .into(),
            author_public: [2; 32].into(),
            action: action.into(),
        };
        let expected = json!({
            "claims": {
                "network": "01".repeat(6), "epoch": "2", "author_seq": "3",
                "issued": "100", "expires": PERMANENT.to_string(),
                "capability_proof": "33".repeat(32), "parents": ["33".repeat(32)]
            },
            "author_public": "02".repeat(32),
            "action": {"type": "grant_capability", "subject": subject, "mask": 4,
                "scope": {"kind": "network"}, "not_before": "100", "expires": "200"}
        });
        assert_eq!(serde_json::to_value(&prepare).unwrap(), expected);
        let mut signed = expected;
        signed["signature"] = json!("00".repeat(64));
        assert_eq!(
            serde_json::to_value(OpDto::from(prepare.into_unsigned())).unwrap(),
            signed
        );
    }

    #[test]
    fn grant_requires_exactly_one_scope_and_valid_values() {
        let subject = "11".repeat(32);
        let resource = "22".repeat(16);
        let base = ["--principal", &subject, "--mask", "4", "--not-before", "100"];
        assert!(action(&base, true).is_err());
        let mut args = base.to_vec();
        args.extend(["--scope-network", "--scope-resource", &resource]);
        assert!(action(&args, true).is_err());
        let mut args = base.to_vec();
        args.extend(["--scope-network", "--expires", "never"]);
        let value = action(&args, true).unwrap();
        assert_eq!(value["scope"], json!({"kind":"network"}));
        assert_eq!(value["expires"], PERMANENT.to_string());
        assert!(action(&["--principal", &subject, "--mask", "0", "--scope-network"], true).is_err());
        assert!(action(&["--principal", "bad", "--mask", "4", "--scope-network"], true).is_err());
        assert!(action(&["--capability", "bad"], false).is_err());
    }
}
