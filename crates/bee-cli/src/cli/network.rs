#[cfg(target_os = "linux")]
mod member;
mod profile;

#[cfg(target_os = "linux")]
use super::diagnostic::Exit;
#[cfg(target_os = "linux")]
use bee_node::management_rpc::hex;
#[cfg(target_os = "linux")]
use serde_json::json;
use std::process::ExitCode;
#[cfg(target_os = "linux")]
use std::{
    io::{self, Write},
    path::PathBuf,
};

#[derive(clap::Subcommand)]
pub(super) enum Command {
    /// 创建网络，默认使用随机 IPv6 ULA /48 地址池
    #[cfg(target_os = "linux")]
    Create(Create),
    /// 邀请本地生成身份的设备并签发离线成员包
    #[cfg(target_os = "linux")]
    Invite(member::Add),
    /// 生成包含可信引导节点的网络配置
    Profile(profile::Profile),
    /// 从已提交治理状态签发或刷新成员包
    #[command(subcommand)]
    #[cfg(target_os = "linux")]
    Member(member::Command),
}

#[cfg(target_os = "linux")]
#[derive(clap::Parser)]
pub(super) struct Create {
    /// 网络显示名，默认使用目录名；不是注册实例名或网络 ID
    #[arg(long, allow_hyphen_values = true)]
    name: Option<String>,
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
    /// 新建管理员目录（可用相对路径，例如 home）
    output: PathBuf,
    /// 输出 JSON
    #[arg(long)]
    json: bool,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, clap::ValueEnum)]
enum NodeDefault {
    Allow,
    Deny,
}

pub(super) fn run(command: Command) -> ExitCode {
    match command {
        #[cfg(target_os = "linux")]
        Command::Invite(args) => member::invite(args),
        #[cfg(target_os = "linux")]
        Command::Member(action) => member::run(action),
        Command::Profile(options) => options.run(),
        #[cfg(target_os = "linux")]
        Command::Create(options) => create(options),
    }
}

#[cfg(target_os = "linux")]
fn create(options: Create) -> ExitCode {
    let output = match std::path::absolute(&options.output) {
        Ok(path) => path,
        Err(error) => return super::diagnostic::fail("NETWORK_CREATE_FAILED", &error.into()),
    };
    let name = options
        .name
        .as_deref()
        .or_else(|| output.file_name()?.to_str())
        .unwrap_or_default();
    let cidrs: Vec<_> = options.cidrs.iter().map(String::as_str).collect();
    let node_default = match options.node_default {
        NodeDefault::Allow => bee_core::management::Effect::Allow,
        NodeDefault::Deny => bee_core::management::Effect::Deny,
    };
    let created = match options.authority.as_deref().map_or_else(
        || bee::network::create(name, &cidrs, node_default, options.dns_domain.as_deref(), &output),
        |authority| {
            bee::network::create_network_with_authority(
                name,
                &cidrs,
                node_default,
                options.dns_domain.as_deref(),
                &output,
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

#[cfg(target_os = "linux")]
fn delivered(result: io::Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("操作已完成，无法输出结果。请检查目标目录。{error}");
            Exit::Failure.process()
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn create_keeps_hyphenated_values_for_business_validation() {
        let parsed =
            Create::try_parse_from(["create", "--name", "-bad", "/no-such-dir/out"]).expect("name value is parsed");
        assert_eq!(parsed.name.as_deref(), Some("-bad"));
        assert!(Create::try_parse_from(["create", "--name", "x", "--name", "y", "/out"]).is_err());
    }
}
