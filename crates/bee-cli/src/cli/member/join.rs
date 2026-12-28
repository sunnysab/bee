use bee_core::{Error, Result};
use bee_node::management_rpc::hex;
use serde_json::{Value, json};
use std::path::PathBuf;

/// 校验离线成员包并安装配置；不启动节点、不注册服务
#[derive(clap::Args)]
pub(in crate::cli) struct Join {
    /// 管理员签发的离线成员包目录
    package: PathBuf,
    /// 已含本机 identity 的设备目录，默认当前目录
    #[arg(default_value = ".")]
    directory: PathBuf,
    /// 仅检查包的身份、签名和快照，不写入配置
    #[arg(long)]
    check: bool,
    /// 独立取得的预期治理根公钥（十六进制）
    #[arg(long)]
    expect_root: Option<String>,
    /// 独立取得的预期网络 ID（十六进制）
    #[arg(long)]
    expect_network: Option<String>,
    /// 指定配置文件的绝对路径
    #[arg(long)]
    config_output: Option<PathBuf>,
    /// 选择已有宿主策略文件（绝对路径）；仅在显式 host 启动时使用
    #[cfg(target_os = "linux")]
    #[arg(long)]
    host_config: Option<PathBuf>,
    /// 使用指定服务实例的控制入口；默认使用设备目录中的 member.sock
    #[cfg(target_os = "linux")]
    #[arg(long)]
    instance: Option<bee::network_registry::Instance>,
    /// 本机监听地址或接口，最多四项
    #[arg(long)]
    bind: Vec<String>,
    /// 覆盖包中固定入口，可重复指定
    #[arg(long, num_args = 2, value_names = ["TICKET", "IP:PORT"])]
    bootstrap: Vec<String>,
    /// 输出 JSON
    #[arg(long)]
    pub(in crate::cli) json: bool,
}

impl Join {
    fn warn(&self, root: &[u8; 32], network: &bee_core::NetworkId) {
        if self.expect_root.is_none() {
            eprintln!(
                "未独立核对治理根，包内签名不能证明来源。请在启动前通过可信渠道核对 root={} network={}",
                hex(root),
                hex(network)
            );
        }
    }
    pub(in crate::cli) fn install(&self) -> Result<Value> {
        let binds: Vec<_> = self.bind.iter().map(String::as_str).collect();
        let package = std::path::absolute(&self.package)?;
        let directory = std::path::absolute(&self.directory)?;
        let mut options = bee::member::JoinOptions::new(&package, &directory);
        options.expected_root = self.expect_root.as_deref().map(crate::cli::decode).transpose()?;
        options.expected_network = self.expect_network.as_deref().map(crate::cli::decode).transpose()?;
        #[cfg(target_os = "linux")]
        {
            options.host_config = self.host_config.as_deref();
        }
        if self.check {
            let verified = bee::member::verify_package(&package, &directory)?;
            options.check_trust(&verified)?;
            self.warn(&verified.root, &verified.network_id);
            return Ok(
                json!({"event":"checked","root":hex(&verified.root),"network":hex(&verified.network_id),"node":hex(&verified.node_id),"root_pinned":self.expect_root.is_some(),"address":verified.address,"bootstrap":verified.bootstrap}),
            );
        }
        options.config_output = self.config_output.as_deref();
        let mut peers = Vec::new();
        for pair in self.bootstrap.as_chunks::<2>().0 {
            let address = pair[1]
                .parse()
                .map_err(|_| Error::Rpc(bee_core::RpcFailure::JoinBootstrapAddress))?;
            peers.push((std::path::Path::new(&pair[0]), address));
        }
        options.bootstraps = &peers;
        options.binds = &binds;
        #[cfg(target_os = "linux")]
        {
            use bee::member::ControlLocation;
            options.control = match self.instance.as_ref() {
                Some(instance) => ControlLocation::Instance(instance),
                None => ControlLocation::Local,
            };
        }
        let joined = bee::member::join(options)?;
        self.warn(&joined.root, &joined.network_id);
        Ok(
            json!({"event":"joined","node":hex(&joined.node_id),"network":hex(&joined.network_id),
            "member_config":joined.config_path,"ticket_file":joined.ticket_path,"root":hex(&joined.root),"root_pinned":self.expect_root.is_some()}),
        )
    }
}

#[derive(clap::Args)]
pub(in crate::cli) struct TicketJoin {
    #[arg(value_name = "state-dir")]
    directory: PathBuf,
    /// 输出 JSON
    #[arg(long)]
    pub(super) json: bool,
    /// 指定配置文件的绝对路径
    #[arg(long)]
    config_output: Option<PathBuf>,
    /// 本机监听地址；Linux 也支持接口
    #[arg(long)]
    bind: Vec<String>,
    /// 成员票据；Windows 需指定完整成员包中的 member.tckt
    #[arg(long, value_name = "FILE")]
    ticket: PathBuf,
    /// 可信网络配置
    #[arg(long, value_name = "PROFILE")]
    network: PathBuf,
    /// 覆盖可信网络配置中的引导地址
    #[arg(long, value_name = "HOST:PORT")]
    bootstrap_endpoint: Option<String>,
    #[cfg(target_os = "linux")]
    /// 本机服务实例名，默认使用网络 ID
    #[arg(long)]
    instance: Option<bee::network_registry::Instance>,
    #[cfg(target_os = "linux")]
    /// 允许发布发现公告
    #[arg(long)]
    announce: bool,
    #[cfg(target_os = "linux")]
    /// 替换原配置并将旧文件保存为 <name>.previous
    #[arg(long)]
    replace_config: bool,
    /// 将配置写入 node.toml
    #[arg(long, conflicts_with = "config_output")]
    node_config: bool,
}

impl TicketJoin {
    pub(super) fn install(&self) -> Result<Value> {
        let binds: Vec<_> = self.bind.iter().map(String::as_str).collect();
        use bee::member::{self, JoinTarget, TicketJoin};
        let target = match self.config_output.as_deref() {
            Some(path) => JoinTarget::Path(path),
            None if self.node_config => JoinTarget::Node,
            None => JoinTarget::Member,
        };
        let profile = super::load_profile(&self.network)?;
        let joined = member::join_with_ticket(
            &profile,
            TicketJoin {
                ticket_path: &self.ticket,
                directory: &self.directory,
                bootstrap: self.bootstrap_endpoint.as_deref(),
                binds: &binds,
                #[cfg(target_os = "linux")]
                announce: self.announce,
                target,
                #[cfg(target_os = "linux")]
                instance: self.instance.as_ref(),
                #[cfg(target_os = "linux")]
                replace: self.replace_config,
            },
        )?;
        Ok(json!({
            "event":"joined","node":hex(&joined.node_id),"network":hex(&joined.network_id),
            "member_config":joined.config_path,"bootstraps":joined.bootstraps,
            "first_start":"start the member with the reported member_config path; join does not change service configuration",
        }))
    }
}
