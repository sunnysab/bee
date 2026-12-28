//! 网络声明的差异和逐项提交结果。保留配置节名，方便对照 TOML。
use super::governance::SubmitOutcome;
use bee::OperationState;
use bee_core::network_config::NetworkPlanSummary;
use std::io::{self, Write};

pub(super) fn network_plan(out: &mut impl Write, summary: &NetworkPlanSummary) -> io::Result<()> {
    writeln!(
        out,
        "新增 {} 项，更新 {} 项，移除 {} 项，保持不变 {} 项。目标配置含 {} 条报文 ACL 规则。",
        summary.to_add.len(),
        summary.to_update.len(),
        summary.to_remove.len(),
        summary.unchanged.len(),
        summary.packet_acl_specs.len()
    )?;
    for (i, change) in summary.preview.iter().enumerate() {
        writeln!(out, "  {}. {change}", i + 1)?;
    }
    for (label, entries) in [
        ("新增", &summary.to_add),
        ("更新", &summary.to_update),
        ("移除", &summary.to_remove),
    ] {
        for entry in entries {
            writeln!(out, "{label}  {}  {}", entry.section, entry.id)?;
        }
    }
    Ok(())
}

pub(super) fn network_apply(summary: &NetworkPlanSummary, operations: &[SubmitOutcome]) -> io::Result<()> {
    let mut out = io::stdout().lock();
    if operations.is_empty() {
        writeln!(out, "网络配置未变化，无需提交。")?;
    } else {
        writeln!(out, "本次请求的变更")?;
    }
    network_plan(&mut out, summary)?;
    for op in operations {
        let state = match (op.state(), op.committed()) {
            (OperationState::Queued, _) => "已排队",
            (OperationState::Committed, true) => "已提交",
            _ => "未知",
        };
        writeln!(
            out,
            "操作 {}  {state}  治理视图就绪 {}  内核路由版本可用 {}",
            op.op_id(),
            flag(op.materialized()),
            flag(op.business_materialized())
        )?;
        if let Some(id) = op.commit_id() {
            writeln!(out, "  提交 ID  {id}")?;
        }
    }
    Ok(())
}

fn flag(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "是",
        Some(false) => "否",
        None => "未知",
    }
}
