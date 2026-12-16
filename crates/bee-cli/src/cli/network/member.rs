use bee::network::{MemberAccess, MemberPackage};
use bee_core::{Error, Result, identity::node_id};
use bee_node::management_rpc::{decode, hex};
use std::{io::Write, path::PathBuf, process::ExitCode};

#[derive(clap::Subcommand)]
pub(in crate::cli) enum Command {
    /// 签发成员包，数据成员默认加入网络指定的互通组
    Add(Add),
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
        decode(&self.public.to_ascii_lowercase()).map_err(|_| Error::Invalid("BAD_PUBLIC_KEY"))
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
        Err(error) => {
            let exit = if matches!(error, Error::OutcomeUnknown { .. }) {
                4
            } else {
                1
            };
            eprintln!("{code}: {error}");
            return ExitCode::from(exit);
        }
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
