use bee_core::{Error, Result};
use serde_json::{Value, json};
use std::path::PathBuf;

/// 安装成员配置，旧成员包仍含永久证书
#[derive(clap::Args)]
#[cfg_attr(
    target_os = "linux",
    command(
        after_help = "请使用绝对路径。默认写入权限为 0700 的状态目录下的 member.toml。
成员包模式允许最多四张引导票据，每张票据最多四个不同的单播地址。
票据模式须同时提供 --ticket 和 --network。覆盖配置前请核对身份与原配置。"
    )
)]
#[cfg_attr(
    windows,
    command(after_help = "请使用绝对路径，默认写入状态目录下的 member.toml。")
)]
pub(in crate::cli) struct Join {
    /// 离线成员包目录
    #[arg(long, value_name = "DIR")]
    #[cfg_attr(
        target_os = "linux",
        arg(required_unless_present = "ticket", conflicts_with = "ticket")
    )]
    #[cfg_attr(windows, arg(required = true))]
    package: Option<PathBuf>,
    /// 指定配置文件的绝对路径，父目录须为当前用户专用目录
    #[arg(long, value_name = "PATH")]
    config_output: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    #[command(flatten)]
    device: Device,
    #[arg(value_name = "state-dir")]
    directory: PathBuf,
    /// 输出 JSON
    #[arg(long)]
    pub(super) json: bool,
}

#[cfg(target_os = "linux")]
#[derive(clap::Args)]
struct Device {
    /// 成员票据
    #[arg(long, requires = "network", value_name = "FILE")]
    ticket: Option<PathBuf>,
    /// 可信网络配置
    #[arg(long, requires = "ticket", value_name = "PROFILE")]
    network: Option<PathBuf>,
    /// 覆盖可信网络配置中的引导地址
    #[arg(long, requires = "ticket", value_name = "HOST:PORT")]
    bootstrap_endpoint: Option<String>,
    /// 本机监听地址，最多四项
    #[arg(long, value_name = "IP:PORT|IFACE:PORT")]
    bind: Vec<String>,
    /// 引导票据与对端地址，可重复指定
    #[arg(long, requires="package", num_args=2, value_names=["TICKET","IP:PORT"])]
    bootstrap: Vec<String>,
    /// 本机服务实例名，默认使用网络 ID
    #[arg(long, conflicts_with = "local_socket")]
    instance: Option<bee::network_registry::Instance>,
    /// 在状态目录中创建 member.sock
    #[arg(long, requires = "package")]
    local_socket: bool,
    /// 允许发布发现公告
    #[arg(long, requires = "ticket")]
    announce: bool,
    /// 替换原配置并将旧文件保存为 <name>.previous
    #[arg(long, requires = "ticket")]
    replace_config: bool,
    /// 将配置写入 node.toml
    #[arg(long, requires = "ticket", conflicts_with = "config_output")]
    node_config: bool,
}

impl Join {
    pub(super) fn mode(&self) -> crate::cli::diagnostic::JoinMode {
        #[cfg(target_os = "linux")]
        if self.device.ticket.is_some() {
            return crate::cli::diagnostic::JoinMode::Ticket;
        }
        crate::cli::diagnostic::JoinMode::Package
    }

    pub(super) fn install(&self) -> Result<Value> {
        #[cfg(target_os = "linux")]
        let binds: Vec<_> = self.device.bind.iter().map(String::as_str).collect();
        #[cfg(target_os = "linux")]
        if let (Some(ticket), Some(profile)) = (&self.device.ticket, &self.device.network) {
            use bee::member::{self, JoinTarget, TicketJoin};
            let target = match self.config_output.as_deref() {
                Some(path) => JoinTarget::Path(path),
                None if self.device.node_config => JoinTarget::Node,
                None => JoinTarget::Member,
            };
            let profile = super::load_profile(profile)?;
            let joined = member::join_with_ticket(
                &profile,
                TicketJoin {
                    ticket_path: ticket,
                    directory: &self.directory,
                    bootstrap: self.device.bootstrap_endpoint.as_deref(),
                    binds: &binds,
                    announce: self.device.announce,
                    target,
                    instance: self.device.instance.as_ref(),
                    replace: self.device.replace_config,
                },
            )?;
            return Ok(json!({
                "event":"joined","node":hex(&joined.node_id),"network":hex(&joined.network_id),
                "member_config":joined.config_path,"bootstraps":joined.bootstraps,
                "first_start":"start the member with the reported member_config path; join does not change service configuration",
            }));
        }
        let package = self
            .package
            .as_deref()
            .ok_or(Error::Invalid("BAD_ONBOARDING_ARGUMENTS"))?;
        let mut options = bee::member::JoinOptions::new(package, &self.directory);
        options.config_output = self.config_output.as_deref();
        #[cfg(target_os = "linux")]
        let mut peers = Vec::new();
        #[cfg(target_os = "linux")]
        {
            for pair in self.device.bootstrap.as_chunks::<2>().0 {
                let address = pair[1]
                    .parse()
                    .map_err(|_| Error::Rpc(bee_core::RpcFailure::JoinBootstrapAddress))?;
                peers.push((std::path::Path::new(&pair[0]), address));
            }
            options.bootstraps = &peers;
            options.binds = &binds;
            use bee::member::ControlLocation;
            options.control = match self.device.instance.as_ref() {
                Some(instance) => ControlLocation::Instance(instance),
                None if self.device.local_socket => ControlLocation::Local,
                None => ControlLocation::Network,
            };
        }
        let joined = bee::member::join(options)?;
        use bee_node::management_rpc::hex;
        Ok(
            json!({"event":"joined","node":hex(&joined.node_id),"network":hex(&joined.network_id),
            "member_config":joined.config_path,"ticket_file":joined.ticket_path}),
        )
    }
}
