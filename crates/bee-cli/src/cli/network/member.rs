use bee::network::{MemberAccess, MemberPackage};
use bee_core::RpcFailure;
use bee_core::{Error, Result, identity::node_id};
use bee_node::management_rpc::{decode, hex};
use std::{io::Write, path::PathBuf, process::ExitCode};

#[derive(clap::Subcommand)]
pub(in crate::cli) enum Command {
    /// 签发成员包，数据成员默认加入网络指定的互通组
    Add(Add),
    /// 从当前已落盘治理状态为获批成员签发包
    IssueCommitted(Committed),
    /// 添加其他成员后为原成员刷新离线包
    Refresh {
        #[command(flatten)]
        member: Member,
        /// 新的成员包目录，已有目录不会被覆盖
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
    },
}

#[derive(clap::Args)]
pub(in crate::cli) struct Committed {
    /// 已停止节点的治理状态文件
    #[arg(long)]
    state: PathBuf,
    /// 治理根与网络 Authority 的私钥文件
    #[arg(long)]
    authority: PathBuf,
    /// 预期网络 ID
    #[arg(long)]
    network: String,
    /// 预期治理纪元
    #[arg(long)]
    epoch: u64,
    /// 预期地址域
    #[arg(long)]
    realm: bee_core::management::RealmId,
    /// 预期链头序号
    #[arg(long)]
    head_sequence: u64,
    /// 预期链头 CommitID
    #[arg(long)]
    head: String,
    /// 已批准设备的公钥
    #[arg(long)]
    public: String,
    /// 邀请票修订号，永久证书使用下一修订号
    #[arg(long)]
    revision: u64,
    /// 邀请有效期（秒）
    #[arg(long, default_value_t = 3600)]
    valid_seconds: u64,
    /// 不存在的绝对输出路径
    #[arg(long)]
    out: PathBuf,
    /// 输出 JSON
    #[arg(long)]
    json: bool,
}

impl Committed {
    fn issue(self) -> Result<MemberPackage> {
        let network =
            decode(&self.network).map_err(|_| Error::Invalid("BAD_PROVISION_ARGUMENTS"))?;
        let head = decode(&self.head).map_err(|_| Error::Invalid("BAD_PROVISION_ARGUMENTS"))?;
        let public = decode(&self.public).map_err(|_| Error::Rpc(RpcFailure::BadPublicKey))?;
        bee::network::issue_committed_member(&bee::network::CommittedMember {
            state_file: &self.state,
            authority_file: &self.authority,
            network,
            epoch: self.epoch,
            realm: self.realm,
            head: (
                self.head_sequence,
                bee_core::management::CommitId::from_bytes(head),
            ),
            public,
            revision: self.revision,
            valid_seconds: self.valid_seconds,
            out: &self.out,
        })
    }
}

#[derive(clap::Args)]
pub(in crate::cli) struct Member {
    /// 网络目录
    #[arg(long, value_name = "DIR")]
    network: PathBuf,
    /// 设备公钥
    #[arg(long, value_name = "HEX")]
    public: String,
    /// 输出 JSON
    #[arg(long)]
    json: bool,
}

impl Member {
    fn subject(&self) -> Result<[u8; 32]> {
        decode(&self.public.to_ascii_lowercase()).map_err(|_| Error::Rpc(RpcFailure::BadPublicKey))
    }
}

#[derive(clap::Parser)]
pub(in crate::cli) struct Add {
    #[command(flatten)]
    member: Member,
    /// 为成员分配的 IP 地址
    #[arg(long, value_name = "IP")]
    address: Option<String>,
    /// 授予中继资格
    #[arg(long)]
    relay: bool,
    /// 不授予业务通信资格
    #[arg(long)]
    no_data: bool,
    /// 加入指定互通组，覆盖网络默认组
    #[arg(long, value_name = "ID", conflicts_with_all = ["no_group", "no_data"])]
    group: Option<std::num::NonZeroU32>,
    /// 不加入互通组，仅使用显式 ACL
    #[arg(long, conflicts_with = "no_data")]
    no_group: bool,
    /// 邀请有效期为 1 到 3600 秒
    #[arg(long, default_value = "3600")]
    valid_seconds: String,
    /// 新的成员包目录，默认按节点 ID 命名
    #[arg(long, value_name = "DIR")]
    out: Option<PathBuf>,
}

impl Add {
    fn issue(self) -> Result<MemberPackage> {
        let address = self
            .address
            .as_deref()
            .map(str::parse)
            .transpose()
            .map_err(|_| Error::Invalid("NETWORK_BAD_ADDRESS"))?;
        let valid_seconds = self
            .valid_seconds
            .parse()
            .map_err(|_| Error::Invalid("BAD_PROVISION_ARGUMENTS"))?;
        let public = self.member.subject()?;
        let out = self
            .out
            .unwrap_or_else(|| PathBuf::from(format!("member-{}", hex(&node_id(&public)))));
        bee::network::add_member(&bee::network::MemberAdd {
            network: &self.member.network,
            public,
            address,
            relay: self.relay,
            access: if self.no_data {
                MemberAccess::NoData
            } else if self.no_group {
                MemberAccess::ExplicitOnly
            } else if let Some(group) = self.group {
                MemberAccess::Group(group)
            } else {
                MemberAccess::NetworkDefault
            },
            valid_seconds,
            out: &out,
        })
    }
}

pub(super) fn run(command: Command) -> ExitCode {
    let (code, json, result) = match command {
        Command::Add(args) => ("NETWORK_MEMBER_ADD_FAILED", args.member.json, args.issue()),
        Command::IssueCommitted(args) => (
            "NETWORK_MEMBER_ISSUE_COMMITTED_FAILED",
            args.json,
            args.issue(),
        ),
        Command::Refresh { member, out } => (
            "NETWORK_MEMBER_REFRESH_FAILED",
            member.json,
            member
                .subject()
                .and_then(|public| bee::network::refresh_member(&member.network, public, &out)),
        ),
    };
    let package = match result {
        Ok(package) => package,
        Err(error) => return super::super::diagnostic::fail(code, &error),
    };
    if json {
        super::delivered(crate::cli::output::write(
            &serde_json::json!({
                "directory":package.directory,"node":hex(&package.node_id),"address":package.address,"revision":package.revision
            }),
            true,
        ))
    } else {
        super::delivered(writeln!(
            std::io::stdout().lock(),
            "成员包  {}",
            package.directory.display()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn add_arguments(args: &[String]) -> std::result::Result<(), String> {
        let fixed = ["add", "--network", "/network", "--public", "invalid"];
        let parsed = Add::try_parse_from(fixed.into_iter().chain(args.iter().map(String::as_str)))
            .map_err(|error| error.to_string())?;
        parsed
            .issue()
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    #[test]
    fn argument_errors_precede_invalid_address() {
        let args = ["--address", "invalid", "--unknown"]
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert!(
            add_arguments(&args)
                .unwrap_err()
                .contains("unexpected argument '--unknown'")
        );
        let args = ["--address", "invalid"].map(str::to_owned);
        assert_eq!(add_arguments(&args).unwrap_err(), "NETWORK_BAD_ADDRESS");
    }

    #[test]
    fn invalid_address_is_checked_before_duration() {
        let args = ["--valid-seconds", "invalid", "--address", "invalid"]
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert_eq!(
            add_arguments(&args).unwrap_err().to_string(),
            "NETWORK_BAD_ADDRESS"
        );
    }
}
