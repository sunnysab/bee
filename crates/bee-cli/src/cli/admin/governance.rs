//! 构造并签署治理操作，支持单项修改和网络配置应用。
use super::{Result, bad, client::Client};
use crate::cli::error::CliError;
use anyhow::Context;
use bee::{CommitId, GovernanceHead, Method, OperationState, OperationStatus, Submission};
use bee_core::{
    identity::Identity,
    management::{self as gov, Action, Op, OpId, OperationClaims, PERMANENT},
    membership::TicketClaims,
};
use bee_local_config::journal::Journal;
use bee_node::management_rpc::{hex, signing_input_base64};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(clap::Args)]
pub(super) struct Signed {
    #[command(flatten)]
    pub(super) connection: crate::cli::endpoint::Connection,
    #[command(flatten)]
    pub(super) options: SigningArgs,
}
#[derive(clap::Args)]
pub(super) struct SigningArgs {
    /// 治理签名身份，同时用于控制认证；已指定 --admin-key 时可省略。
    #[arg(long, value_name = "FILE")]
    signer: Option<String>,
    /// 委托签名者的授权操作 ID。
    #[arg(long)]
    proof: Option<OpId>,
    /// 等待治理提交。
    #[arg(long)]
    wait: bool,
    /// 等待本机治理视图就绪，不代表远端业务已生效。
    #[arg(long)]
    wait_materialized: bool,
    /// 等待上限，单位毫秒。
    #[arg(long, default_value_t=super::TIMEOUT, value_parser=clap::value_parser!(u32).range(..=30000))]
    timeout: u32,
}

impl Signed {
    fn connect(mut self) -> anyhow::Result<(Client, SigningOptions)> {
        let signer = self
            .options
            .signer
            .or_else(|| self.connection.admin_key.as_ref()?.to_str().map(str::to_owned))
            .ok_or_else(|| CliError::bad_arguments("MANAGEMENT_SIGNER_REQUIRED"))?;
        self.connection.admin_key.get_or_insert_with(|| signer.clone().into());
        let client = Client::connect(self.connection)?;
        let signing = SigningOptions {
            signer,
            proof: self.options.proof.unwrap_or(OpId::NONE),
            wait: self.options.wait || self.options.wait_materialized,
            wait_materialized: self.options.wait_materialized,
            timeout: self.options.timeout,
        };
        Ok((client, signing))
    }
    pub(super) fn execute(self, action: Action) -> anyhow::Result<()> {
        action.encode()?;
        self.execute_with(|_, _| Ok(action))
    }
    pub(super) fn execute_with(
        self,
        build: impl FnOnce(&Client, &GovernanceHead) -> anyhow::Result<Action>,
    ) -> anyhow::Result<()> {
        let (client, signing) = self.connect()?;
        let mut writer = signing.open(&client)?;
        let action = build(&client, &writer.head)?;
        let method = match &action {
            Action::AddMember(_) => Method::MembersAdd,
            Action::RemoveMember(_) => Method::MembersRemove,
            Action::SetDnsDomain(_)
            | Action::SetNodeName { .. }
            | Action::SetServiceName { .. }
            | Action::SetDnsAlias { .. }
                if writer.author.public() != writer.head.governance_public =>
            {
                return Err(CliError::precondition("MANAGEMENT_DNS_ROOT_REQUIRED").into());
            }
            _ => Method::ManagementSubmitOp,
        };
        let rule = match &action {
            Action::PutFirewallRule(put) => Some(put.rule.rule.to_string()),
            _ => None,
        };
        let result = writer.submit(&client, method, action, writer.wait);
        if client.json
            && let Err(error) = &result
            && let Some(pending) = pending_operation(error)
        {
            client.output_mutation(&pending)?;
        }
        let (_, outcome) = match &rule {
            Some(id) => result.context(format!("（规则 {id}）"))?,
            None => result?,
        };
        let mut value = outcome.value()?;
        if let Some(id) = rule {
            value["rule"] = json!(id);
        }
        client.output_mutation(&value)
    }
}
struct SigningOptions {
    signer: String,
    proof: OpId,
    wait: bool,
    wait_materialized: bool,
    timeout: u32,
}
impl SigningOptions {
    fn open(self, client: &Client) -> Result<Writer> {
        let author = bee_local_config::identity::load(Path::new(&self.signer))?;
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
#[derive(Debug)]
struct SubmittedId(OpId);
impl std::fmt::Display for SubmittedId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, " 请用 bee admin governance op-status {} 核对原操作。", self.0)
    }
}
fn pending_operation(error: &anyhow::Error) -> Option<Value> {
    if let Some(CliError::GovernanceWait {
        code,
        target,
        op_id,
        committed,
        receipt,
        source,
        ..
    }) = error.downcast_ref::<CliError>()
    {
        let status = match source.as_ref() {
            bee::ClientError::WaitTimeout { status, .. } => status.as_deref(),
            _ => None,
        };
        return Some(json!({
            "state": if *committed { "committed" } else { "unknown" },
            "code": code, "op_id": op_id.to_string(), "wait_for": target,
            "query": format!("bee admin governance op-status {op_id}"),
            "receipt": receipt, "status": status,
        }));
    }
    let id = error.downcast_ref::<SubmittedId>()?.0;
    if crate::cli::error::describe(error).1 != crate::cli::diagnostic::Exit::Unknown {
        return None;
    }
    Some(
        json!({"state":"unknown","code":"MANAGEMENT_RESULT_UNKNOWN","op_id":id.to_string(),"query":format!("bee admin governance op-status {id}")}),
    )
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
        let submission = submission.map_err(CliError::from).context(SubmittedId(id))?;
        let external_root_required = !self.has_root() && !submission.committed();
        if external_root_required {
            eprintln!("提案 {id} 已排队，等待外部治理根节点提交。");
        }
        let outcome = if wait {
            SubmitOutcome::Status(Box::new(client.wait(
                id,
                self.timeout,
                self.wait_materialized,
                Some(&submission),
            )?))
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

#[derive(clap::Subcommand)]
pub(super) enum Governance {
    /// 读取当前治理头。
    Head,
    /// 列出治理提交。
    Commits,
    /// 仅向新建的受保护文件导出一条已签名治理提交。
    CommitExport {
        state_file: std::path::PathBuf,
        #[arg(long)]
        seq: std::num::NonZeroU64,
        #[arg(long)]
        output: std::path::PathBuf,
    },
    /// 离线验签并追加紧接当前治理头的一条提交，须先停止目标实例。
    CommitImport {
        state_file: std::path::PathBuf,
        #[arg(long)]
        input: std::path::PathBuf,
    },
    #[command(flatten)]
    Capability(Capability),
    /// 查询治理操作状态。
    OpStatus { op_id: OpId },
    /// 等待治理提交，可要求本机治理视图就绪。
    Wait {
        op_id: OpId,
        #[arg(long,default_value_t=super::TIMEOUT,value_parser=clap::value_parser!(u32).range(..=30000))]
        timeout: u32,
        #[arg(long)]
        require_materialized: bool,
    },
    #[cfg(target_os = "linux")]
    #[command(flatten)]
    Offline(super::epoch::Offline),
}
impl Governance {
    pub(super) fn run(self, connection: crate::cli::endpoint::Connection) -> anyhow::Result<()> {
        use bee_local_config::management_store;
        if matches!(self, Self::CommitExport { .. } | Self::CommitImport { .. })
            && (connection.endpoint.socket.is_some()
                || connection.endpoint.instance.is_some()
                || connection.admin_key.is_some())
        {
            return Err(bad().into());
        }
        let receipt = |seq: u64| {
            if connection.json {
                println!("{}", json!({"seq": seq}));
            } else {
                println!("seq={seq}");
            }
            Ok(())
        };
        match self {
            Self::CommitExport {
                state_file,
                seq,
                output,
            } => {
                let bytes = management_store::export_commit(&state_file, seq.get()).context("COMMIT_EXPORT_FAILED")?;
                bee_provision::storage::publish(&output, &bytes).context("COMMIT_PUBLISH_FAILED")?;
                receipt(seq.get())
            }
            Self::CommitImport { state_file, input } => {
                let bytes = bee_local_config::protected(&input, gov::MAX_COMMIT).context("COMMIT_INPUT_FAILED")?;
                let seq = management_store::append_commit(&state_file, &bytes).context("COMMIT_IMPORT_FAILED")?;
                receipt(seq)
            }

            #[cfg(target_os = "linux")]
            Self::Offline(cmd) => cmd
                .run(connection.json)
                .map_err(anyhow::Error::from)
                .context("EPOCH_FAILED"),
            Self::Capability(cmd) => {
                let (options, action) = cmd.action()?;
                Signed { connection, options }.execute(action)
            }
            query => {
                let client = Client::connect(connection)?;
                let gov = client.rpc.governance();
                let result = match query {
                    Self::Head => Client::value(&gov.head()?)?,
                    Self::Commits => Client::listing(&gov.commits()?)?,
                    Self::OpStatus { op_id } => Client::value(&gov.op_status(&op_id)?)?,
                    Self::Wait {
                        op_id,
                        timeout,
                        require_materialized,
                    } => {
                        let result = client.wait(op_id, timeout, require_materialized, None);
                        if client.json
                            && let Err(error) = &result
                            && let Some(pending) = pending_operation(error)
                        {
                            client.output_mutation(&pending)?;
                        }
                        Client::value(&result?)?
                    }
                    _ => unreachable!(),
                };
                client.output(&result)
            }
        }
    }
}
fn mask_help() -> String {
    use bee_core::management::*;
    format!(
        "权限位：MANAGE_MEMBERS {MANAGE_MEMBERS}、MANAGE_ACL {MANAGE_ACL}、ALLOCATE_ADDRESSES {ALLOCATE_ADDRESSES}、MANAGE_IP_POOLS {MANAGE_IP_POOLS}、PUBLISH_SERVICES {PUBLISH_SERVICES}、MANAGE_PEERING {MANAGE_PEERING}、DELEGATE_ADMIN {DELEGATE_ADMIN}、ALLOCATE_OWN_ADDRESS {ALLOCATE_OWN_ADDRESS}"
    )
}
#[derive(clap::Subcommand)]
pub(super) enum Capability {
    /// 授予主体治理权限。
    #[command(after_help=mask_help())]
    GrantCapability {
        #[command(flatten)]
        options: SigningArgs,
        /// 主体 ID，区别于节点 ID。
        #[arg(long,value_parser=super::directory::id::<32>)]
        principal: [u8; 32],
        #[arg(long)]
        mask: u16,
        #[arg(long, required_unless_present = "scope_resource", conflicts_with = "scope_resource")]
        scope_network: bool,
        #[arg(long)]
        scope_resource: Option<gov::ResourceId>,
        #[arg(long)]
        not_before: Option<u64>,
        #[arg(long,default_value="never",value_parser=super::directory::expiry)]
        expires: u64,
    },
    /// 按授权操作 ID 撤销权限。
    RevokeCapability {
        #[command(flatten)]
        options: SigningArgs,
        #[arg(long)]
        capability: OpId,
    },
}
impl Capability {
    fn action(self) -> Result<(SigningArgs, Action)> {
        let (options, action) = match self {
            Self::GrantCapability {
                options,
                principal,
                mask,
                scope_resource,
                not_before,
                expires,
                ..
            } => {
                let not_before = match not_before {
                    Some(t) => t,
                    None => SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_err(|_| CliError::precondition("CLOCK_UNAVAILABLE"))?
                        .as_secs(),
                };
                (
                    options,
                    Action::GrantCapability(gov::GrantCapability {
                        subject: gov::PrincipalId(principal),
                        mask,
                        scope: scope_resource.map_or(gov::Scope::Network, gov::Scope::Resource),
                        not_before,
                        expires,
                    }),
                )
            }
            Self::RevokeCapability { options, capability } => (
                options,
                Action::RevokeCapability(gov::RevokeCapability { grant: capability }),
            ),
        };
        action.encode().map_err(|_| bad())?;
        Ok((options, action))
    }
}

pub(super) fn write_network(
    signed: Signed,
    desired: &bee_core::network_config::NetworkConfig,
    expected_head: Option<CommitId>,
) -> anyhow::Result<()> {
    let (client, signing) = signed.connect()?;
    let client = &client;
    let (plan, view) = client.plan(desired)?;
    if expected_head.is_some_and(|id| id != view.head_id) {
        return Err(CliError::precondition("STALE_VERSION").into());
    }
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
    let mut actions = plan.actions.into_iter().peekable();
    let result = (|| -> anyhow::Result<()> {
        while let Some(action) = actions.next() {
            let more = actions.peek().is_some();
            let (id, receipt) = writer.submit(client, Method::ManagementSubmitOp, action, false)?;
            // 等待和刷新治理头都可能失败，不能因此丢弃已经拿到的回执。
            outcomes.push(receipt);
            let outcome = outcomes.last_mut().expect("刚记录的回执");
            if (writer.wait || more)
                && let SubmitOutcome::Submission { submission, .. } = &*outcome
            {
                match client.wait(id, writer.timeout, writer.wait_materialized, Some(submission)) {
                    Ok(status) => *outcome = SubmitOutcome::Status(Box::new(status)),
                    Err(error) => {
                        // 超时详情可能已经确认提交；不能继续把该操作显示为排队中。
                        if let Some(CliError::GovernanceWait { source, .. }) = error.downcast_ref::<CliError>()
                            && let bee::ClientError::WaitTimeout {
                                status: Some(status), ..
                            } = source.as_ref()
                            && status.committed
                        {
                            *outcome = SubmitOutcome::Status(status.clone());
                        }
                        return Err(error);
                    }
                }
            }
            if more {
                let head = client.author_head(&writer.author, &writer.proof)?;
                if head.commit_id != outcome.commit_id().ok_or_else(CliError::bad_response)? {
                    return Err(CliError::precondition("STALE_VERSION").into());
                }
                writer.head = head;
            }
        }
        Ok(())
    })();
    let remaining = actions.len();
    let unexecuted = &plan.summary.preview[plan.summary.preview.len().saturating_sub(remaining)..];
    if client.json {
        let mut operations: Vec<Value> = outcomes.iter().map(SubmitOutcome::value).collect::<Result<_>>()?;
        let mut in_flight = result.as_ref().err().and_then(pending_operation);
        // 等待失败时最后一项已有回执；提交本身结果未知时则没有，不能移走前一项。
        if let Err(error) = &result
            && let Some(CliError::GovernanceWait { op_id, .. }) = error.downcast_ref::<CliError>()
            && let Some(last) = outcomes.last().filter(|op| op.op_id() == *op_id)
            && let Some(Value::Object(mut observation)) = in_flight.take()
        {
            if last.committed() {
                let operation = operations
                    .last_mut()
                    .and_then(Value::as_object_mut)
                    .ok_or_else(CliError::bad_response)?;
                operation.extend(observation);
            } else {
                observation.insert("receipt".into(), operations.pop().ok_or_else(CliError::bad_response)?);
                in_flight = Some(Value::Object(observation));
            }
        }
        let mut report =
            json!({"state":outcomes.last().map(SubmitOutcome::state),"operations":operations,"summary":plan.summary});
        if let Err(error) = &result {
            report["state"] = json!("interrupted");
            if let Some(pending) = in_flight {
                report["in_flight"] = pending;
            }
            report["exit_code"] = json!(crate::cli::error::describe(error).1.code());
            report["unexecuted"] = json!(unexecuted);
            report["interrupted_at"] = json!(plan.summary.preview.len() - remaining);
        }
        client.output_mutation(&report)?;
    } else if result.is_ok() || !outcomes.is_empty() {
        super::display::network_apply(&plan.summary, &outcomes)
            .map_err(|source| CliError::undelivered("MANAGEMENT_RESULT_UNDELIVERED", source))?;
    }
    result.with_context(|| {
        format!(
            "。第 {} 项中断，后续 {} 项未执行：{}。请核对操作状态并重新预览。",
            plan.summary.preview.len() - remaining,
            remaining,
            unexecuted.join("；")
        )
    })
}
/// 先提交成员移除操作，再广播短期票据撤销。
pub(super) fn revoke_member(
    signed: Signed,
    authority: [u8; 32],
    claims: TicketClaims,
    key: Option<&str>,
) -> anyhow::Result<()> {
    if let Some(key) = key {
        super::client::request_key(key)?;
    }
    let (client, signing) = signed.connect()?;
    let client = &client;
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
            let mut governance = pending_operation(&error).unwrap_or_else(|| json!({}));
            if governance["state"] != "committed" {
                governance["state"] = json!("not_confirmed");
            }
            governance["error"] = json!(crate::cli::error::text(&error));
            client.output_mutation(&json!({
                "governance":governance,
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

#[cfg(test)]
mod tests {
    use super::*;
    use bee_node::management_rpc::{ActionDto, OpDto, PrepareOp};
    use clap::FromArgMatches;

    fn action(arguments: &[&str], grant: bool) -> Result<Value> {
        let command = if grant { "grant-capability" } else { "revoke-capability" };
        let matches = super::super::commands::command()
            .try_get_matches_from(
                ["admin", "governance", command, "--signer", "identity"]
                    .into_iter()
                    .chain(arguments.iter().copied()),
            )
            .map_err(|_| bad())?;
        let (_, action) = Capability::from_arg_matches(matches.subcommand().unwrap().1)
            .map_err(|_| bad())?
            .action()?;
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
        let admin = super::super::commands::Admin::from_arg_matches(&matches).unwrap();
        assert!(admin.connection.json);
        assert_eq!(
            admin.connection.endpoint.socket.as_deref(),
            Some(Path::new("/unused/member.sock"))
        );
        let (signing, action) = Capability::from_arg_matches(matches.subcommand().unwrap().1)
            .unwrap()
            .action()
            .unwrap();
        assert!(signing.wait);
        assert_eq!(signing.timeout, 500);
        let prepare = PrepareOp {
            claims: OperationClaims {
                network: [1; 6],
                epoch: 2,
                author_seq: 3,
                issued: 100,
                expires: PERMANENT,
                capability_proof: signing.proof.unwrap(),
                parents: vec![signing.proof.unwrap()],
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
