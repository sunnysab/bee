use bee::ticket;
use bee_core::{
    Result,
    identity::node_id,
    membership::{Ticket, TicketClaims},
};
use bee_node::management_rpc::hex;
use std::{path::PathBuf, process::ExitCode};

#[derive(clap::Subcommand)]
pub(super) enum Command {
    /// 使用受保护的 TOML 文件或命令行参数签发成员票据
    Issue(Issue),
}

#[derive(clap::Args)]
pub(super) struct Issue {
    /// 签发配置文件，权限须为 0600
    #[arg(
        value_name = "config.toml",
        conflicts_with = "fields",
        required_unless_present = "fields"
    )]
    config: Option<PathBuf>,
    #[command(flatten)]
    fields: Fields,
    /// 输出 JSON
    #[arg(long)]
    json: bool,
}

#[derive(clap::Args)]
#[group(id = "fields", multiple = true)]
struct Fields {
    /// 签发身份文件
    #[arg(long, value_name = "FILE", required_unless_present = "config")]
    authority: Option<PathBuf>,
    /// 网络 ID
    #[arg(long, value_name = "HEX", required_unless_present = "config")]
    network: Option<String>,
    /// 设备公钥
    #[arg(long, value_name = "HEX", required_unless_present = "config")]
    public: Option<String>,
    /// 新票据的绝对路径，不能覆盖已有文件
    #[arg(long, value_name = "FILE", required_unless_present = "config")]
    out: Option<PathBuf>,
    /// 修订号，默认为 1
    #[arg(long)]
    revision: Option<u64>,
    /// 有效期为 1 到 3600 秒，省略时长期有效
    #[arg(long,value_parser=clap::value_parser!(u64).range(1..=3600))]
    valid_seconds: Option<u64>,
    /// 授予中继资格
    #[arg(long)]
    relay: bool,
    /// 不授予业务通信资格
    #[arg(long)]
    no_data: bool,
    /// 签发撤销票据，须同时指定 --no-data 且不授予中继资格
    #[arg(long)]
    revoked: bool,
}

impl Fields {
    fn issue(self) -> Result<Ticket> {
        let (Some(authority), Some(network), Some(public), Some(out)) =
            (self.authority, self.network, self.public, self.out)
        else {
            return Err(bee_core::Error::Invalid("BAD_PROVISION_ARGUMENTS"));
        };
        let now = bee_provision::unix_seconds()?;
        ticket::issue(
            &authority,
            &out,
            TicketClaims {
                network: crate::cli::decode(&network)?,
                subject: crate::cli::decode(&public)?,
                revision: self.revision.unwrap_or(1),
                not_before: now,
                expires: self
                    .valid_seconds
                    .map_or(u64::MAX, |seconds| now.saturating_add(seconds)),
                relay: self.relay,
                data: !self.no_data,
                revoked: self.revoked,
            },
        )
    }
}

pub(super) fn run(Command::Issue(args): Command) -> ExitCode {
    let issued = match args.config {
        Some(path) => ticket::issue_from_file(&path),
        None => args.fields.issue(),
    };
    let claims = match issued {
        Ok(ticket) => ticket.claims,
        Err(error) => {
            eprintln!("PROVISION_FAILED: {error}");
            let code = if matches!(error, bee_core::Error::OutcomeUnknown { .. }) {
                4
            } else {
                1
            };
            return ExitCode::from(code);
        }
    };
    let summary = serde_json::json!({
        "event":"ticket_issued","node":hex(&node_id(&claims.subject)),
        "public":hex(&claims.subject),"network":hex(&claims.network),
        "revision":claims.revision,"expires":claims.expires,"relay":claims.relay,
        "data":claims.data,"revoked":claims.revoked,
    });
    match super::output::write(&summary, args.json) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("票据已签发，无法显示结果。请检查输出文件。{error}");
            ExitCode::FAILURE
        }
    }
}
