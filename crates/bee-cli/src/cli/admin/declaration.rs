//! 网络声明在建立连接之前完成读取和规范化；迁移不使用控制入口。
use super::{
    Client, display,
    governance::{self, Signed, SigningArgs},
};
use crate::cli::{endpoint::Connection, error::CliError};
use bee_local_config::network_config;
use bee_node::management_rpc::ActionDto;
use clap::Subcommand;
use serde_json::json;
use std::{
    fs,
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

#[derive(Subcommand)]
pub(super) enum Declaration {
    /// 以 TOML 导出网络声明。
    Export {
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, conflicts_with = "output")]
        split_dir: Option<PathBuf>,
    },
    /// 按管理范围预览变更。
    Plan { file: PathBuf },
    /// 逐项签署并应用网络声明。
    Apply {
        file: PathBuf,
        #[command(flatten)]
        options: SigningArgs,
    },
    /// 将旧声明拆分到新目录，不修改原文件或运行状态。
    Migrate {
        file: PathBuf,
        #[arg(long)]
        output_dir: PathBuf,
    },
}

fn create(path: &Path, text: &str) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()
}
fn write_pair(dir: &Path, (network, access): (String, String)) -> anyhow::Result<()> {
    fs::DirBuilder::new().mode(0o700).create(dir)?;
    create(&dir.join("access.toml"), &access)?;
    let main = dir.join("network.toml");
    create(&main, &network)?;
    network_config::load(&main).map_err(CliError::from)?;
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}
impl Declaration {
    pub(super) fn run(self, connection: Connection) -> anyhow::Result<()> {
        match self {
            Declaration::Migrate { file, output_dir } => {
                let files = network_config::migrate(&file, "access.toml").map_err(CliError::from)?;
                write_pair(&output_dir, files)?;
                if connection.json {
                    crate::cli::output::write(
                        &json!({"state":"written","output_dir":output_dir,"applied":false}),
                        true,
                    )?;
                } else {
                    writeln!(
                        io::stdout().lock(),
                        "已写入 {}，未应用。请核对网络身份、地址和访问策略后再切换。",
                        output_dir.display()
                    )?;
                }
                Ok(())
            }
            Declaration::Export { output, split_dir } => {
                let client = Client::connect(connection)?;
                let (text, view) = client.export()?;
                if let Some(dir) = split_dir {
                    write_pair(
                        &dir,
                        network_config::split(text.as_bytes(), "access.toml").map_err(CliError::from)?,
                    )?;
                    client.output(&json!({"output_dir":dir,"view":view}))
                } else if let Some(path) = output {
                    create(&path, &text)?;
                    client.output(&json!({"output":path,"view":view}))
                } else if client.json {
                    client.output(&json!({"toml":text,"view":view}))
                } else {
                    write!(io::stdout().lock(), "{text}")?;
                    Ok(())
                }
            }
            Declaration::Plan { file } => {
                let desired = network_config::load(&file).map_err(CliError::from)?;
                let client = Client::connect(connection)?;
                let (plan, view) = client.plan(&desired)?;
                if !client.json {
                    display::network_plan(&mut io::stdout().lock(), &plan.summary)?;
                    return Ok(());
                }
                client.output(&json!({"view":view,"summary":plan.summary,"actions":plan.actions.into_iter().map(ActionDto::from).collect::<Vec<_>>()}))
            }
            Declaration::Apply { file, options } => {
                let desired = network_config::load(&file).map_err(CliError::from)?;
                governance::write_network(Signed { connection, options }, &desired)
            }
        }
    }
}
