use bee_node::service;
use std::{path::PathBuf, process::ExitCode};

#[derive(clap::Subcommand)]
pub(super) enum Command {
    /// 按配置启动访客
    Run {
        /// 每个运行事件输出一行 JSON
        #[arg(long)]
        json: bool,
        #[cfg(target_os = "linux")]
        /// 使用指定的本地传输策略
        #[arg(long, value_name = "FILE")]
        policy: Option<PathBuf>,
        config: PathBuf,
    },
    /// 为指定网络创建访客身份
    KeyCreate {
        #[arg(value_parser=network)]
        network_id: bee_core::NetworkId,
        path: PathBuf,
        /// 输出 JSON
        #[arg(long)]
        json: bool,
    },
}

fn network(value: &str) -> Result<bee_core::NetworkId, &'static str> {
    bee_node::management_rpc::decode(value).map_err(|_| "网络 ID 必须是 12 个小写十六进制字符")
}

pub(super) fn run(command: Command) -> ExitCode {
    match command {
        Command::Run {
            config,
            #[cfg(target_os = "linux")]
            policy,
            json,
        } => super::result(
            "GUEST_FAILED",
            super::output::events(json).and_then(|()| {
                #[cfg(target_os = "linux")]
                if let Some(policy) = policy {
                    return service::run_native_guest(&config, &policy);
                }
                service::run_guest(&config)
            }),
        ),
        Command::KeyCreate { network_id, path, json } => {
            use bee_core::service::grant::guest_id;
            use bee_node::management_rpc::hex;
            let created = bee::identity::create(&path).map(|identity| {
                serde_json::json!({
                    "event":"guest_key", "public":hex(&identity.public),
                    "guest":hex(&guest_id(network_id,&identity.public)),
                    "authority_private_exported":false
                })
            });
            super::output::report("GUEST_KEY_FAILED", json, created)
        }
    }
}
