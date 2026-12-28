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
#[cfg(target_os = "linux")]
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
};
use std::{
    io::{self, Write},
    path::PathBuf,
};

#[derive(Subcommand)]
pub(super) enum Declaration {
    /// 以 TOML 导出网络声明。
    Export {
        #[cfg(target_os = "linux")]
        #[arg(long)]
        output: Option<PathBuf>,
        #[cfg(target_os = "linux")]
        #[arg(long, conflicts_with = "output")]
        split_dir: Option<PathBuf>,
    },
    /// 按管理范围预览变更。
    Plan { file: PathBuf },
    /// 逐项签署并应用网络声明。
    Apply {
        file: PathBuf,
        /// 预览时的治理头 ID；无声明版本的手写文件及旧导出必须提供。
        #[arg(long, value_name="HEX", value_parser=super::operations::checkpoint)]
        expected_head: Option<bee::CommitId>,
        #[command(flatten)]
        options: SigningArgs,
    },
    /// 将旧声明拆分到新目录，不修改原文件或运行状态。
    #[cfg(target_os = "linux")]
    Migrate {
        file: PathBuf,
        #[arg(long)]
        output_dir: PathBuf,
    },
}

#[derive(Debug)]
struct DeclarationContext {
    text: String,
    _source: Box<network_config::DeclarationError>,
}
impl std::fmt::Display for DeclarationContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}
fn declaration_error(error: Box<network_config::DeclarationError>) -> anyhow::Error {
    let code = match &error.cause {
        bee_core::Error::Io(_) => "NETWORK_CONFIG_READ_FAILED",
        bee_core::Error::Invalid(code) => *code,
        _ => "NETWORK_CONFIG_INVALID",
    };
    let pos = error
        .position
        .map(|(line, col)| format!(":{line}:{col}"))
        .unwrap_or_default();
    let mut context = format!("  {}{pos} {error}", error.path.display().to_string().escape_debug());
    if let Some((path, line, col)) = &error.referenced_from {
        context.push_str(&format!(
            "  access_file: {}:{line}:{col}",
            path.display().to_string().escape_debug()
        ));
    }
    let classified = if matches!(
        error.cause,
        bee_core::Error::Io(_) | bee_core::Error::Invalid("NETWORK_CONFIG_PROTECTED_FILE")
    ) {
        return anyhow::Error::new(CliError::precondition(code)).context(DeclarationContext {
            text: context,
            _source: error,
        });
    } else {
        CliError::invalid_input(code, error)
    };
    anyhow::Error::new(classified).context(context)
}

#[cfg(target_os = "linux")]
fn create(path: &Path, text: &str) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()
}
#[cfg(target_os = "linux")]
fn write_pair(dir: &Path, (network, access): (String, String)) -> anyhow::Result<()> {
    fs::DirBuilder::new().mode(0o700).create(dir)?;
    create(&dir.join("access.toml"), &access)?;
    let main = dir.join("network.toml");
    create(&main, &network)?;
    network_config::load(&main).map_err(declaration_error)?;
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}
impl Declaration {
    pub(super) fn run(self, connection: Connection) -> anyhow::Result<()> {
        self.execute(connection).map_err(|error| {
            if let Some(CliError::Core(source)) = error.downcast_ref::<CliError>()
                && matches!(
                    source.as_ref(),
                    bee_core::Error::Invalid("NETWORK_CONFIG_STALE_POLICY" | "NETWORK_CONFIG_INCOMPLETE_EXPORT")
                )
            {
                return error.context("；请从新版节点重新导出声明，合并预期修改后再预览。");
            }
            error
        })
    }

    fn execute(self, connection: Connection) -> anyhow::Result<()> {
        match self {
            #[cfg(target_os = "linux")]
            Declaration::Migrate { file, output_dir } => {
                let files = network_config::migrate(&file, "access.toml").map_err(declaration_error)?;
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
            Declaration::Export {
                #[cfg(target_os = "linux")]
                output,
                #[cfg(target_os = "linux")]
                split_dir,
            } => {
                let client = Client::connect(connection)?;
                let (text, view) = client.export()?;
                #[cfg(target_os = "linux")]
                if let Some(dir) = split_dir {
                    write_pair(
                        &dir,
                        network_config::split(text.as_bytes(), "access.toml").map_err(CliError::from)?,
                    )?;
                    return client.output(&json!({"output_dir":dir,"view":view}));
                } else if let Some(path) = output {
                    create(&path, &text)?;
                    return client.output(&json!({"output":path,"view":view}));
                }
                if client.json {
                    client.output(&json!({"toml":text,"view":view}))
                } else {
                    write!(io::stdout().lock(), "{text}")?;
                    Ok(())
                }
            }
            Declaration::Plan { file } => {
                let desired = network_config::load(&file).map_err(declaration_error)?;
                let client = Client::connect(connection)?;
                let (plan, view) = client.plan(&desired)?;
                if !client.json {
                    display::network_plan(&mut io::stdout().lock(), &plan.summary)?;
                    writeln!(io::stdout().lock(), "预览治理头：--expected-head {}", view.head_id)?;
                    return Ok(());
                }
                client.output(&json!({"view":view,"summary":plan.summary,"actions":plan.actions.into_iter().map(ActionDto::from).collect::<Vec<_>>()}))
            }
            Declaration::Apply {
                file,
                options,
                expected_head,
            } => {
                let desired = network_config::load(&file).map_err(declaration_error)?;
                if !desired.policies.declaration_versions && expected_head.is_none() {
                    return Err(CliError::precondition(
                        "NETWORK_CONFIG_HEAD_REQUIRED：请先执行 plan，核对变更后提供 --expected-head",
                    )
                    .into());
                }
                governance::write_network(Signed { connection, options }, &desired, expected_head)
            }
        }
    }
}
