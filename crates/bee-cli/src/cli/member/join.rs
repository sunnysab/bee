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
            for pair in self.device.bootstrap.chunks_exact(2) {
                let address = pair[1]
                    .parse()
                    .map_err(|_| Error::Invalid("JOIN_BOOTSTRAP_ADDRESS"))?;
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
    pub(super) fn hint(&self, code: &str) -> Option<&'static str> {
        Some(match code {
            "BAD_ONBOARDING_ARGUMENTS" => "请查看 bee member join --help，选择成员包或票据模式。",
            "BAD_ONBOARDING_PATH" => "状态目录、输入文件和输出文件都需要绝对路径。",
            "UNSAFE_STATE_DIRECTORY" => {
                "请用 ls -ld 检查状态目录，应为当前用户所有的真实目录，权限为 0700。"
            }
            "JOIN_BIND_ADDRESS" => {
                "最多指定四个不同的 --bind IP:PORT 或 --bind IFACE:PORT，地址须符合网络范围。"
            }
            "JOIN_BOOTSTRAP_ADDRESS" if self.package.is_some() => {
                "请为每个 --bootstrap TICKET IP:PORT 指定不同的单播地址，IPv6 地址用方括号括起。"
            }
            "JOIN_BOOTSTRAP_ADDRESS" => {
                "请用 --bootstrap-endpoint HOST:PORT 指定网络配置允许的引导地址。"
            }
            "JOIN_BOOTSTRAP_IDENTITY_MISMATCH" => "请核对引导票据与网络配置中的公钥和签发机构。",
            "JOIN_DISCOVERY_REQUIRED" => {
                "请检查本机的 discovery.secret 和 discovery.seeds，详见 bee member discovery --help。"
            }
            "JOIN_BOOTSTRAP_LIMIT" => "最多指定四张引导票据，每张票据最多四个地址。",
            "SELF_ENDPOINT_HINT" | "SELF_BOOTSTRAP_TICKET" => {
                "请用其他成员的票据和地址作为引导信息。"
            }
            "JOIN_CONTROL_SOCKET" if self.package.is_some() => {
                "请确认 member.sock 未被占用且路径长度符合限制，也可以省略 --local-socket 使用服务默认入口。"
            }
            "JOIN_CONFIG_EXISTS" if self.package.is_some() => {
                "请保留现有状态，检查配置、member.tckt 和状态目录是否已存在，确认设备路径后再重试。"
            }
            "JOIN_CONFIG_EXISTS" => {
                "请检查配置及其 .previous 文件。使用 --replace-config 前请查看 bee member join --help。"
            }
            "JOIN_IDENTITY_REQUIRED" => "请选择包含本机原始 identity 文件的状态目录。",
            "JOIN_CERTIFICATE_REQUIRED" | "JOIN_CERTIFICATE_MISMATCH" if self.package.is_some() => {
                "请使用 invite.tckt 与 member.tckt 匹配的完整成员包，必要时请管理员运行 bee network member refresh。"
            }
            "JOIN_TICKET_MISMATCH" => {
                "请核对设备公钥和网络密钥。若票据已撤销或身份不符，请管理员为本机重新签发票据。"
            }
            _ => return None,
        })
    }
}
