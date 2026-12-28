//! 成员停机时直接读取治理存储。只有明确确认并通过备份检查后才能轮换。
use super::{Result, bad};
use crate::cli::error::CliError;
use bee_node::management::epoch::{self, Inspection, ResetPlan};
use bee_node::management_rpc::hex;
use serde_json::json;
use std::{io::Write, path::PathBuf};

#[derive(clap::Subcommand)]
pub(super) enum Offline {
    /// 离线检查治理存储。
    #[command(name = "epoch-inspect")]
    Inspect {
        state_file: PathBuf,
        #[arg(long)]
        backup_dir: Option<PathBuf>,
    },
    /// 离线导出治理声明。
    #[command(name = "epoch-export")]
    Export {
        state_file: PathBuf,
        #[arg(long)]
        realm: Option<bee_core::management::RealmId>,
        #[arg(long)]
        output: Option<PathBuf>,
        /// 为更高纪元的新空链导出重建副本，不继承旧链操作版本。
        #[arg(long, value_name = "N")]
        for_epoch: Option<u64>,
    },
    /// 列出轮换将移除的文件。
    #[command(name = "epoch-plan")]
    Plan {
        state_file: PathBuf,
        #[arg(long)]
        backup_dir: PathBuf,
        #[arg(long)]
        epoch: u64,
    },
    /// 备份轮换涉及的文件并校验 SHA-256。
    #[command(name = "epoch-backup")]
    Backup {
        state_file: PathBuf,
        #[arg(long)]
        backup_dir: PathBuf,
    },
    /// 核验备份并移除旧纪元文件。
    #[command(name = "epoch-apply")]
    Apply {
        state_file: PathBuf,
        #[arg(long)]
        backup_dir: PathBuf,
        #[arg(long)]
        epoch: u64,
        #[arg(long, value_name = "rotate-epoch")]
        confirm: String,
        #[arg(long)]
        force_reason: Option<String>,
    },
}
#[derive(Default)]
struct Options {
    state_file: PathBuf,
    backup_dir: Option<PathBuf>,
    epoch: Option<u64>,
    realm: Option<bee_core::management::RealmId>,
    output: Option<PathBuf>,
    confirm: Option<String>,
    force_reason: Option<String>,
    json: bool,
}
impl Offline {
    pub(super) fn run(self, json: bool) -> Result<()> {
        match self {
            Self::Inspect { state_file, backup_dir } => inspect(&Options {
                state_file,
                backup_dir,
                json,
                ..Default::default()
            }),
            Self::Export {
                state_file,
                realm,
                output,
                for_epoch,
            } => export(&Options {
                epoch: for_epoch,
                state_file,
                realm,
                output,
                json,
                ..Default::default()
            }),
            Self::Plan {
                state_file,
                backup_dir,
                epoch,
            } => print_plan(&Options {
                state_file,
                backup_dir: Some(backup_dir),
                epoch: Some(epoch),
                json,
                ..Default::default()
            }),
            Self::Backup { state_file, backup_dir } => backup(&Options {
                state_file,
                backup_dir: Some(backup_dir),
                json,
                ..Default::default()
            }),
            Self::Apply {
                state_file,
                backup_dir,
                epoch,
                confirm,
                force_reason,
            } => apply(&Options {
                state_file,
                backup_dir: Some(backup_dir),
                epoch: Some(epoch),
                confirm: Some(confirm),
                force_reason,
                json,
                ..Default::default()
            }),
        }
    }
}
fn inspect(options: &Options) -> Result<()> {
    let inspection = epoch::inspect(&options.state_file)?;
    emit(options, &summary(&inspection), &text(&inspection))
}

fn export(options: &Options) -> Result<()> {
    let (text, epoch) = match options.epoch {
        Some(target) => (
            epoch::rotation_toml(&options.state_file, options.realm, target)?,
            target,
        ),
        None => (
            epoch::salvage_toml(&options.state_file, options.realm)?,
            epoch::inspect(&options.state_file)?.context.epoch,
        ),
    };
    if let Some(path) = &options.output {
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        return emit(
            options,
            &json!({"output":path.to_string_lossy(),"epoch":epoch.to_string()}),
            &format!("已导出到 {}\n", path.display()),
        );
    }
    if options.json {
        return emit(options, &json!({"toml":text,"epoch":epoch.to_string()}), "");
    }
    write!(std::io::stdout().lock(), "{text}")?;
    Ok(())
}

fn print_plan(options: &Options) -> Result<()> {
    let plan = build_plan(options)?;
    let mut text = format!(
        "治理纪元轮换计划\n  状态文件  {}\n  当前纪元  {}\n  目标纪元  {}\n  备份目录  {}\n\n",
        plan.inspection.state_file.display(),
        plan.inspection.context.epoch,
        plan.target_epoch,
        plan.backup_dir.display()
    );
    text.push_str("  将删除的文件\n");
    for file in plan.inspection.epoch_bound() {
        text.push_str(&format!(
            "    - {} ({}, {} 字节)\n",
            file.path.display(),
            file.reason,
            file.size
        ));
    }
    text.push_str("\n  保留的文件\n");
    for file in plan.inspection.preserved() {
        text.push_str(&format!("    = {}\n", file.path.display()));
    }
    if let Some(reason) = plan.inspection.rotation_reason()
        && reason != "capacity"
    {
        text.push_str(&format!(
            "\n警告：治理存储因 {reason} 停用，可能有其他恢复方式。删除全部治理记录不可逆。\n执行 epoch-apply 时必须指定 --force-reason {reason}。\n"
        ));
    }
    text.push_str(
        "\n本次只显示计划，未写入文件。请先用 epoch-backup 备份，再执行 epoch-apply --confirm rotate-epoch。\n",
    );
    emit(options, &plan_json(&plan), &text)
}

fn backup(options: &Options) -> Result<()> {
    let backup_dir = options.backup_dir.as_deref().ok_or_else(bad)?;
    let inspection = epoch::inspect_for_backup(&options.state_file, backup_dir)?;
    let mut copied = Vec::new();
    for file in inspection.epoch_bound() {
        let target = epoch::backup_file(&inspection.state_file, backup_dir, &file.path)?;
        let digest = epoch::verify_backup(&file.path, &target)?;
        copied.push(json!({
            "source":file.path.to_string_lossy(),
            "backup":target.to_string_lossy(),
            "sha256":hex(&digest),
        }));
    }
    let text = format!(
        "已将 {} 个文件备份到 {}，每份备份均已通过 SHA-256 校验\n",
        copied.len(),
        backup_dir.display()
    );
    emit(
        options,
        &json!({"backup_dir":backup_dir.to_string_lossy(),"files":copied}),
        &text,
    )
}

fn apply(options: &Options) -> Result<()> {
    let plan = build_plan(options)?;
    let confirmation = options.confirm.as_deref().unwrap_or_default();
    let reason = plan.inspection.rotation_reason();
    let removed = epoch::reset(&plan, confirmation, options.force_reason.as_deref())?;
    let mut text = format!(
        "已删除 {} 个文件。请将 [management].epoch 设为 {}，再启动成员以初始化新状态。\n",
        removed.len(),
        plan.target_epoch
    );
    if reason != Some("capacity") {
        text.push_str(&format!(
            "警告：本次已通过 --force-reason 确认按 {} 原因强制轮换。\n",
            reason.unwrap_or("unavailable")
        ));
    }
    emit(
        options,
        &json!({
            "removed":removed.iter().map(|path| path.to_string_lossy()).collect::<Vec<_>>(),
            "epoch":plan.target_epoch.to_string(),
        }),
        &text,
    )
}

fn build_plan(options: &Options) -> Result<ResetPlan> {
    let backup = options.backup_dir.as_deref().ok_or_else(bad)?;
    let epoch = options.epoch.ok_or_else(bad)?;
    Ok(epoch::plan(&options.state_file, backup, epoch)?)
}

fn summary(inspection: &Inspection) -> serde_json::Value {
    let mut value = epoch::describe(inspection);
    value["files"] = json!(
        inspection
            .files
            .iter()
            .map(|file| json!({
                "path":file.path.to_string_lossy(),
                "reason":file.reason,
                "size":file.size,
            }))
            .collect::<Vec<_>>()
    );
    value
}

fn plan_json(plan: &ResetPlan) -> serde_json::Value {
    json!({
        "state_file":plan.inspection.state_file.to_string_lossy(),
        "current_epoch":plan.inspection.context.epoch.to_string(),
        "target_epoch":plan.target_epoch.to_string(),
        "backup_dir":plan.backup_dir.to_string_lossy(),
        "drop":plan.inspection.epoch_bound().map(|file| file.path.to_string_lossy()).collect::<Vec<_>>(),
        "keep":plan.inspection.preserved().map(|file| file.path.to_string_lossy()).collect::<Vec<_>>(),
    })
}

fn text(inspection: &Inspection) -> String {
    let mut out = format!(
        "状态文件  {}\n网络      {}\n所有者    {}\n治理公钥  {}\n当前纪元  {}\n链头      {} {}\n可用性    {}\n终止原因  {}\n",
        inspection.state_file.display(),
        hex(&inspection.context.network),
        hex(&inspection.context.owner),
        hex(&inspection.context.root),
        inspection.context.epoch,
        inspection.head.0,
        inspection.head.1,
        if inspection.unavailable { "不可用" } else { "可用" },
        inspection.rotation_reason().unwrap_or("无"),
    );
    let usage = inspection.usage;
    out.push_str(&format!(
        "容量（{} 条操作，单位为字节）\n  治理材料  {} / {}\n  状态镜像  {} / {}\n",
        usage.ops, usage.material_used, usage.material_limit, usage.image_used, usage.image_limit
    ));
    for file in &inspection.files {
        out.push_str(&format!(
            "  [{:18}] {} ({} 字节)\n",
            file.reason,
            file.path.display(),
            file.size
        ));
    }
    out
}

fn emit(options: &Options, value: &serde_json::Value, human: &str) -> Result<()> {
    let mut out = std::io::stdout().lock();
    if options.json {
        writeln!(out, "{}", serde_json::to_string(value).map_err(CliError::from)?)?;
    } else {
        write!(out, "{human}")?;
    }
    Ok(())
}
