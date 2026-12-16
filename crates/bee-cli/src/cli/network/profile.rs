use crate::provision;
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
        let json = self.json;
        match self.create() {
            Ok(value) => super::delivered(crate::cli::output::write(&value, json)),
            Err(error) => {
                eprintln!("PROVISION_FAILED: {error}");
                ExitCode::FAILURE
            }
        }
    }

    fn create(self) -> bee_core::Result<serde_json::Value> {
        if self.binds.len() > 4 || self.endpoints.len() > 4 || self.dht_bootstrap.len() > 8 {
            return Err(bee_core::Error::Invalid("BAD_PROVISION_ARGUMENTS"));
        }
        let bootstrap_public = provision::decode(&self.bootstrap_public)
            .map_err(|_| bee_core::Error::Invalid("NETWORK_PROFILE_INVALID"))?;
        provision::network_profile(provision::ProfileSpec {
            authority: self.authority,
            bootstrap_public,
            bootstrap_ticket: self.bootstrap_ticket,
            binds: self.binds,
            endpoints: self.endpoints,
            dht_bootstrap: self.dht_bootstrap,
            alias: self.alias,
            output: self.output,
        })
    }
}
