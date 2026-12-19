use bee::network::profile::{self, ProfileError, ProfileSpec};
use bee_node::management_rpc::hex;
use std::{path::PathBuf, process::ExitCode};

#[derive(clap::Args)]
pub(in crate::cli) struct Profile {
    /// 签发身份文件
    #[arg(long)]
    authority: PathBuf,
    /// 引导节点公钥
    #[arg(long)]
    bootstrap_public: String,
    /// 引导节点票据文件
    #[arg(long)]
    bootstrap_ticket: PathBuf,
    /// 本机监听地址，最多四项
    #[arg(long = "bind", required = true, value_name = "IP:PORT|IFACE:PORT")]
    binds: Vec<String>,
    /// 远端引导地址，最多四项
    #[arg(long = "endpoint", required = true, value_name = "HOST:PORT")]
    endpoints: Vec<String>,
    /// DHT 引导节点，最多八项
    #[arg(long, value_name = "ROUTER")]
    dht_bootstrap: Vec<String>,
    /// 本地别名
    #[arg(long)]
    alias: Option<String>,
    /// 配置文件的绝对路径
    output: PathBuf,
    /// 输出 JSON
    #[arg(long)]
    json: bool,
}

impl Profile {
    pub(super) fn run(self) -> ExitCode {
        crate::cli::output::report("PROVISION_FAILED", self.json, self.create())
    }

    fn create(self) -> bee_core::Result<serde_json::Value> {
        let request = ProfileSpec {
            authority: self.authority,
            bootstrap_public: crate::cli::decode(&self.bootstrap_public)
                .map_err(|_| bee_core::Error::Rpc(bee_core::RpcFailure::NetworkProfileInvalid))?,
            bootstrap_ticket: self.bootstrap_ticket,
            binds: self.binds,
            endpoints: self.endpoints,
            dht_bootstrap: self.dht_bootstrap,
            alias: self.alias,
            output: self.output,
        };
        let created = profile::create(&request).map_err(|error| match error {
            ProfileError::InvalidBind { index } => {
                eprintln!(
                    "第 {} 个 --bind 无效，值为 {:?}",
                    index + 1,
                    request.binds[index]
                );
                bee_core::Error::Rpc(bee_core::RpcFailure::NetworkProfileInvalid)
            }
            ProfileError::Provision(error) => error,
        })?;
        Ok(serde_json::json!({
            "event":"network_profile_created",
            "network":hex(&created.network_id),
            "alias":created.alias,
            "authorities":[hex(&created.authority)],
            "bootstrap":{"public":hex(&request.bootstrap_public),"ticket_file":request.bootstrap_ticket},
            "bootstrap_endpoints":request.endpoints,
            "path":request.output,
            "next":"hand this profile and its bootstrap ticket to the device, then run bee member join",
        }))
    }
}
