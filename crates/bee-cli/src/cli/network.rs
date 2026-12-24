mod member;
mod profile;

use super::diagnostic::Exit;
use bee_node::management_rpc::hex;
use serde_json::json;
use std::{
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};

#[derive(clap::Subcommand)]
pub(super) enum Command {
    /// 创建网络，默认使用随机 IPv6 ULA /48 地址池
    Create(Create),
    /// 生成包含可信引导节点的网络配置
    Profile(profile::Profile),
    /// 签发或刷新离线成员包
    #[command(subcommand)]
    Member(member::Command),
}

#[derive(clap::Parser)]
pub(super) struct Create {
    /// 网络显示名称
    #[arg(long, allow_hyphen_values = true)]
    name: String,
    /// 地址池前缀，可重复指定，网段不能重叠
    #[arg(long = "cidr", value_name = "CIDR")]
    cidrs: Vec<String>,
    /// 节点间默认访问策略
    #[arg(long, value_enum, default_value = "allow")]
    node_default: NodeDefault,
    /// 随治理记录分发的网络域名，例如 office.bee
    #[arg(long, value_name = "DOMAIN")]
    dns_domain: Option<String>,
    /// 复用的既有治理根身份文件；省略时生成新根
    #[arg(long, value_name = "FILE")]
    authority: Option<PathBuf>,
    /// 新建网络目录的绝对路径
    output: PathBuf,
    /// 输出 JSON
    #[arg(long)]
    json: bool,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum NodeDefault {
    Allow,
    Deny,
}

pub(super) fn run(command: Command) -> ExitCode {
    match command {
        Command::Member(action) => member::run(action),
        Command::Profile(options) => options.run(),
        Command::Create(options) => create(options),
    }
}

fn create(options: Create) -> ExitCode {
    let cidrs: Vec<_> = options.cidrs.iter().map(String::as_str).collect();
    let node_default = match options.node_default {
        NodeDefault::Allow => bee_core::management::Effect::Allow,
        NodeDefault::Deny => bee_core::management::Effect::Deny,
    };
    let created = match options.authority.as_deref().map_or_else(
        || {
            bee::network::create(
                &options.name,
                &cidrs,
                node_default,
                options.dns_domain.as_deref(),
                &options.output,
            )
        },
        |authority| {
            bee::network::create_network_with_authority(
                &options.name,
                &cidrs,
                node_default,
                options.dns_domain.as_deref(),
                &options.output,
                authority,
            )
        },
    ) {
        Ok(created) => created,
        Err(error) => {
            let (code, exit) = match &error {
                bee::network::CreateError::Core(error) => (
                    super::diagnostic::hint_key(error).unwrap_or(""),
                    super::diagnostic::exit(error),
                ),
                bee::network::CreateError::Cidr { .. } => ("NETWORK_CIDR_INVALID", Exit::Failure),
            };
            return super::diagnostic::fail_display("NETWORK_CREATE_FAILED", code, &error, exit);
        }
    };
    if options.json {
        delivered(super::output::write(
            &json!({
                "event":"network_created","network":hex(&created.network_id),
                "authority_public":hex(&created.authority_public),"directory":created.directory,"cidrs":created.cidrs
            }),
            true,
        ))
    } else {
        let mut out = io::stdout().lock();
        delivered(created.cidrs.iter().try_for_each(|cidr| writeln!(out, "CIDR: {cidr}")))
    }
}

fn delivered(result: io::Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("操作已完成，无法输出结果。请检查目标目录。{error}");
            Exit::Failure.process()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn create_keeps_hyphenated_values_for_business_validation() {
        let parsed =
            Create::try_parse_from(["create", "--name", "-bad", "/no-such-dir/out"]).expect("name value is parsed");
        assert_eq!(parsed.name, "-bad");
        assert!(Create::try_parse_from(["create", "--name", "x", "--name", "y", "/out"]).is_err());
    }
}
