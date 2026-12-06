//! `bee admin governance epoch-*`: offline epoch rotation.
//!
//! These commands never open the admin socket. A latched store refuses every live method, so
//! the tool has to read the file directly; it therefore runs on a stopped member and works
//! with no socket at all. The read-only subcommands are always safe, and the destructive one
//! prints a plan unless it is given both a backup directory and the exact confirmation.
use super::{BAD, CliError, Result};
use bee_node::management::epoch::{self, Inspection, ResetPlan};
use serde_json::json;
use std::{io::Write, os::unix::fs::OpenOptionsExt, path::PathBuf, process::ExitCode};

pub(super) fn dispatch(words: &[&str], rest: &[String]) -> Option<ExitCode> {
    let (command, arguments) = match (words, rest) {
        (
            [
                "governance",
                command @ ("epoch-inspect" | "epoch-export" | "epoch-plan" | "epoch-backup"
                | "epoch-apply"),
            ],
            arguments,
        ) => (*command, arguments),
        _ => return None,
    };
    Some(match run(command, arguments) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("EPOCH_FAILED: {}", error.0);
            ExitCode::from(error.1)
        }
    })
}

struct Options {
    state_file: PathBuf,
    backup_dir: Option<PathBuf>,
    epoch: Option<u64>,
    realm: Option<[u8; 16]>,
    output: Option<PathBuf>,
    confirm: Option<String>,
    force_reason: Option<String>,
    json: bool,
}

fn parse(arguments: &[String]) -> Result<Options> {
    let mut state_file = None;
    let mut options = Options {
        state_file: PathBuf::new(),
        backup_dir: None,
        epoch: None,
        realm: None,
        output: None,
        confirm: None,
        force_reason: None,
        json: false,
    };
    let mut iter = arguments.iter().map(String::as_str);
    while let Some(word) = iter.next() {
        if word == "--json" {
            if options.json {
                return Err(BAD.into());
            }
            options.json = true;
            continue;
        }
        if !word.starts_with("--") {
            if state_file.replace(PathBuf::from(word)).is_some() {
                return Err(BAD.into());
            }
            continue;
        }
        let value = iter
            .next()
            .filter(|value| !value.starts_with("--"))
            .ok_or(BAD)?;
        match word {
            "--backup-dir" if options.backup_dir.is_none() => {
                options.backup_dir = Some(PathBuf::from(value))
            }
            "--epoch" if options.epoch.is_none() => {
                options.epoch = Some(value.parse().map_err(|_| CliError::from(BAD))?)
            }
            "--realm" if options.realm.is_none() => {
                options.realm =
                    Some(bee_node::management_rpc::decode(value).map_err(|_| CliError::from(BAD))?)
            }
            "--output" if options.output.is_none() => options.output = Some(PathBuf::from(value)),
            "--confirm" if options.confirm.is_none() => options.confirm = Some(value.to_owned()),
            "--force-reason" if options.force_reason.is_none() => {
                options.force_reason = Some(value.to_owned())
            }
            _ => return Err(BAD.into()),
        }
    }
    options.state_file = state_file.ok_or(BAD)?;
    Ok(options)
}

fn run(command: &str, arguments: &[String]) -> Result<()> {
    let options = parse(arguments)?;
    match command {
        "epoch-inspect" => inspect(&options),
        "epoch-export" => export(&options),
        "epoch-plan" => print_plan(&options),
        "epoch-backup" => backup(&options),
        "epoch-apply" => apply(&options),
        _ => Err(BAD.into()),
    }
}

fn inspect(options: &Options) -> Result<()> {
    let inspection = epoch::inspect(&options.state_file)?;
    emit(options, &summary(&inspection), &text(&inspection))
}

fn export(options: &Options) -> Result<()> {
    let text = epoch::salvage_toml(&options.state_file, options.realm)?;
    let inspection = epoch::inspect(&options.state_file)?;
    if let Some(path) = &options.output {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        return emit(
            options,
            &json!({"output":path.to_string_lossy(),"epoch":inspection.context.epoch.to_string()}),
            &format!("wrote {}\n", path.display()),
        );
    }
    if options.json {
        return emit(
            options,
            &json!({"toml":text,"epoch":inspection.context.epoch.to_string()}),
            "",
        );
    }
    write!(std::io::stdout().lock(), "{text}")?;
    Ok(())
}

fn print_plan(options: &Options) -> Result<()> {
    let plan = build_plan(options)?;
    let mut text = format!(
        "epoch rotation plan\n  state_file   {}\n  from epoch   {}\n  to epoch     {}\n  backup dir   {}\n\n",
        plan.inspection.state_file.display(),
        plan.inspection.context.epoch,
        options.epoch.unwrap_or_default(),
        plan.backup_dir.display()
    );
    text.push_str("  drop:\n");
    for file in &plan.files {
        text.push_str(&format!(
            "    - {} ({}, {} bytes)\n",
            file.path.display(),
            file.reason,
            file.size
        ));
    }
    text.push_str("\n  keep:\n");
    for file in plan.inspection.preserved() {
        text.push_str(&format!("    = {}\n", file.path.display()));
    }
    if let Some(reason) = plan.inspection.rotation_reason()
        && reason != "capacity"
    {
        text.push_str(&format!(
            "\nwarning: the store latched for `{reason}`, not capacity. That reason may have a\n\
             cheaper recovery path; deleting every governance fact is irreversible. epoch-apply\n\
             requires --force-reason {reason} to proceed.\n"
        ));
    }
    text.push_str(
        "\nThis only lists the plan; nothing was written. Back up with epoch-backup,\n\
         then repeat with epoch-apply --confirm rotate-epoch.\n",
    );
    emit(options, &plan_json(&plan), &text)
}

fn backup(options: &Options) -> Result<()> {
    let plan = build_plan(options)?;
    let mut copied = Vec::new();
    for file in &plan.files {
        let target = epoch::backup_file(&plan.inspection.state_file, &plan.backup_dir, &file.path)?;
        let digest = epoch::verify_backup(&file.path, &target)?;
        copied.push(json!({
            "source":file.path.to_string_lossy(),
            "backup":target.to_string_lossy(),
            "sha256":hex(&digest),
        }));
    }
    let text = format!(
        "backed up {} file(s) to {}; each copy verified by SHA-256\n",
        copied.len(),
        plan.backup_dir.display()
    );
    emit(
        options,
        &json!({"backup_dir":plan.backup_dir.to_string_lossy(),"files":copied}),
        &text,
    )
}

fn apply(options: &Options) -> Result<()> {
    let plan = build_plan(options)?;
    let confirmation = options.confirm.as_deref().unwrap_or_default();
    let reason = plan.inspection.rotation_reason();
    let removed = epoch::reset(&plan, confirmation, options.force_reason.as_deref())?;
    let mut text = format!(
        "removed {} epoch-bound file(s); start the member with the new [management].epoch to create a fresh state\n",
        removed.len()
    );
    if reason != Some("capacity") {
        text.push_str(&format!(
            "warning: the store latched for `{}`, not capacity; --force-reason overrode a reason that may have a cheaper recovery path\n",
            reason.unwrap_or("unavailable")
        ));
    }
    emit(
        options,
        &json!({
            "removed":removed.iter().map(|path| path.to_string_lossy()).collect::<Vec<_>>(),
            "epoch":options.epoch.unwrap_or_default().to_string(),
        }),
        &text,
    )
}

/// A plan needs a target epoch. `epoch-backup` does not name one, so it defaults to the next
/// one: the plan's target only gates whether the store has latched and whether the epoch
/// advances, and a backup does not depend on which epoch follows.
fn build_plan(options: &Options) -> Result<ResetPlan> {
    let backup = options.backup_dir.as_deref().ok_or(BAD)?;
    let epoch = match options.epoch {
        Some(epoch) => epoch,
        None => epoch::inspect(&options.state_file)?.context.epoch + 1,
    };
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
        "backup_dir":plan.backup_dir.to_string_lossy(),
        "drop":plan.files.iter().map(|file| file.path.to_string_lossy()).collect::<Vec<_>>(),
        "keep":plan.inspection.preserved().map(|file| file.path.to_string_lossy()).collect::<Vec<_>>(),
    })
}

fn text(inspection: &Inspection) -> String {
    let mut out = format!(
        "state_file          {}\nnetwork             {}\nowner               {}\ngovernance key      {}\nepoch               {}\nhead                {} {}\nunavailable         {}\nreason              {}\n",
        inspection.state_file.display(),
        hex(&inspection.context.network),
        hex(&inspection.context.owner),
        hex(&inspection.context.root),
        inspection.context.epoch,
        inspection.head.0,
        hex(&inspection.head.1),
        inspection.unavailable,
        inspection.rotation_reason().unwrap_or("none"),
    );
    let usage = inspection.usage;
    out.push_str(&format!(
        "capacity (ops {})\n  material  {} / {}\n  image     {} / {}\n",
        usage.ops, usage.material_used, usage.material_limit, usage.image_used, usage.image_limit
    ));
    for file in &inspection.files {
        out.push_str(&format!(
            "  [{:18}] {} ({} bytes)\n",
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
        writeln!(out, "{}", serde_json::to_string(value).map_err(|_| BAD)?)?;
    } else {
        write!(out, "{human}")?;
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bee_node::management_rpc::hex(bytes)
}
