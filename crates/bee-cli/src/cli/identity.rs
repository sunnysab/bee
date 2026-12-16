use bee::identity;
use bee_node::management_rpc::hex;
use std::{io::Write, path::PathBuf, process::ExitCode};

#[derive(clap::Subcommand)]
pub(super) enum Command {
    /// 创建本地身份，不覆盖已有文件
    Create(Options),
    /// 查看身份公钥和标识符
    Show(Options),
}

#[derive(clap::Args)]
pub(super) struct Options {
    /// 身份文件的绝对路径
    path: PathBuf,
    /// 输出 JSON
    #[arg(long)]
    json: bool,
}

pub(super) fn run(command: Command) -> ExitCode {
    let (options, event, result) = match &command {
        Command::Create(options) => (options, "identity_created", identity::create(&options.path)),
        Command::Show(options) => (options, "identity_info", identity::inspect(&options.path)),
    };
    let identity = match result {
        Ok(identity) => identity,
        Err(error) => {
            eprintln!("PROVISION_FAILED: {error}");
            let code = if matches!(error, bee::Error::OutcomeUnknown { .. }) {
                4
            } else {
                1
            };
            return ExitCode::from(code);
        }
    };
    let public = hex(&identity.public);
    let node = hex(&identity.node_id);
    let network = hex(&identity.network_if_authority);
    let mut out = std::io::stdout().lock();
    let written = if options.json {
        let value = serde_json::json!({ "event": event, "public": public, "node": node, "network": network });
        writeln!(out, "{value}")
    } else {
        writeln!(
            out,
            "身份文件  {}\n公钥      {public}\n节点 ID   {node}\n用此身份建网时的网络 ID  {network}",
            options.path.display()
        )
    };
    match written {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("身份操作已完成，输出失败。请用 bee identity show 核对文件。{error}");
            ExitCode::FAILURE
        }
    }
}
