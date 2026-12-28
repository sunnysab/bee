//! 管理命令的分页、业务参数与结果展示。
use crate::cli::error::CliError;
use bee::{GovernanceHead, GovernanceView, OperationStatus};
use bee_core::{
    identity::Identity,
    management::OpId,
    network_config::{NetworkConfig, NetworkPlan},
};
use serde_json::Value;
use std::io::Write;

pub(super) struct Client {
    pub(super) rpc: bee::Client,
    pub(super) json: bool,
}

impl Client {
    pub(super) fn connect(options: crate::cli::endpoint::Connection) -> Result<Self, CliError> {
        let json = options.json;
        let rpc = options.connect()?;
        Ok(Self { rpc, json })
    }

    pub(super) fn value<T: serde::Serialize>(value: &T) -> Result<Value, CliError> {
        serde_json::to_value(value).map_err(|_| CliError::bad_response())
    }

    pub(super) fn listing<T: serde::Serialize, V: serde::Serialize>(
        list: &bee::Listing<T, V>,
    ) -> Result<Value, CliError> {
        let mut value = Self::value(list)?;
        value["next_cursor"] = Value::Null;
        Ok(value)
    }

    pub(super) fn author_head(&self, author: &Identity, proof: &OpId) -> Result<GovernanceHead, CliError> {
        Ok(self
            .rpc
            .governance()
            .author_head(&author.public(), (*proof != OpId::NONE).then_some(*proof))?)
    }

    fn write_output(&self, value: &Value) -> std::io::Result<()> {
        crate::cli::output::write(value, self.json)
    }

    pub(super) fn output(&self, value: &Value) -> anyhow::Result<()> {
        self.write_output(value).map_err(CliError::from)?;
        Ok(())
    }

    /// 写入操作可能已经生效；结果无法交付时按未知结果报告，并把标识符附在错误后面。
    pub(super) fn output_mutation(&self, value: &Value) -> anyhow::Result<()> {
        self.write_output(value).map_err(|source| {
            let mut error = anyhow::Error::new(CliError::undelivered("MANAGEMENT_RESULT_UNDELIVERED", source));
            for receipt in value["operations"]
                .as_array()
                .into_iter()
                .flatten()
                .chain(value.get("in_flight"))
                .chain(value.get("governance"))
            {
                if let Some(id) = receipt["op_id"].as_str() {
                    error = error.context(format!(" (op_id={id})"));
                }
            }
            for field in ["op_id", "reload_id", "rejoin_id", "run_id", "ticket_sha256"] {
                if let Some(id) = value[field].as_str() {
                    error = error.context(format!(" ({field}={id})"));
                }
            }
            error
        })
    }

    pub(super) fn output_settings<T: serde::Serialize>(&self, result: &T, complete: bool) -> anyhow::Result<()> {
        self.output_mutation(&Self::value(result)?)?;
        if !complete {
            return Err(CliError::SaveUnconfirmed.into());
        }
        Ok(())
    }

    pub(super) fn peers(&self, paths: bool) -> anyhow::Result<()> {
        let value = if paths {
            Self::listing(&self.rpc.observability().paths()?)?
        } else {
            Self::listing(&self.rpc.observability().neighbors()?)?
        };
        if self.json {
            return self.output(&value);
        }
        let items = value["items"].as_array().ok_or_else(CliError::bad_response)?;
        let mut out = std::io::stdout().lock();
        if paths {
            writeln!(out, "路径  对端  类型  调度模式  传输方式  本地地址  远端地址  RTT")?;
            for path in items {
                writeln!(
                    out,
                    "{}  {}  {}  {}  {}  {}  {}  {}",
                    display(path, "path"),
                    display(path, "peer"),
                    display(path, "kind"),
                    display(path, "scheduler_mode"),
                    display(path, "transport"),
                    display(path, "local"),
                    display(path, "remote"),
                    rtt(path)
                )?;
            }
        } else {
            writeln!(out, "节点 ID  别名  节点 IP  端点  活跃路径  RTT")?;
            for peer in items {
                let paths = peer["active_paths"].as_array().ok_or_else(CliError::bad_response)?;
                let endpoints = peer["endpoints"].as_array().ok_or_else(CliError::bad_response)?;
                writeln!(
                    out,
                    "{}  {}  {},{}  {}  {}  {}",
                    display(peer, "node"),
                    display(peer, "alias"),
                    display(peer, "node_ipv4"),
                    display(peer, "node_ipv6"),
                    join(endpoints.iter().map(|e| e.as_str().unwrap_or("-"))),
                    join(paths.iter().map(|p| format!(
                        "{}/{} 经 {}",
                        display(p, "kind"),
                        display(p, "transport"),
                        display(p, "remote")
                    ))),
                    join(paths.iter().map(rtt))
                )?;
            }
        }
        Ok(())
    }

    pub(super) fn wait(
        &self,
        id: OpId,
        timeout: u32,
        materialized: bool,
        receipt: Option<&bee::Submission>,
    ) -> anyhow::Result<OperationStatus> {
        self.rpc
            .governance()
            .wait_commit(&id, timeout, materialized)
            .map_err(|source| {
                let (code, observed) = match &source {
                    bee::ClientError::WaitTimeout { status, .. } => ("WAIT_TIMEOUT", status.as_deref()),
                    bee::ClientError::Rejected { .. } if receipt.is_none() => {
                        return anyhow::Error::new(CliError::from(source))
                            .context(format!("。请用 bee admin governance op-status {id} 查询操作状态。"));
                    }
                    _ => ("WAIT_FAILED", None),
                };
                let committed =
                    observed.is_some_and(|status| status.committed) || receipt.is_some_and(bee::Submission::committed);
                CliError::GovernanceWait {
                    code,
                    target: if materialized { "materialized" } else { "committed" },
                    progress: if committed && materialized {
                        "治理已提交，尚未确认本机治理视图就绪。"
                    } else if committed {
                        "治理已提交。"
                    } else {
                        "尚未确认治理提交。"
                    },
                    op_id: id,
                    committed,
                    receipt: receipt.cloned().map(Box::new),
                    source: Box::new(source),
                }
                .into()
            })
    }

    pub(super) fn export(&self) -> Result<(String, GovernanceView), CliError> {
        let export = self.rpc.network().export()?;
        Ok((export.toml, export.view))
    }

    pub(super) fn plan(&self, desired: &NetworkConfig) -> Result<(NetworkPlan, GovernanceView), CliError> {
        let export = self.rpc.network().export()?;
        Ok((export.plan(desired)?, export.view))
    }
}

pub(super) fn request_key(key: &str) -> Result<&str, CliError> {
    Ok(bee::Client::request_key(key)?)
}
fn display<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field].as_str().unwrap_or("-")
}
fn join(items: impl Iterator<Item = impl AsRef<str>>) -> String {
    let text = items.map(|item| item.as_ref().to_owned()).collect::<Vec<_>>().join(",");
    if text.is_empty() { "-".into() } else { text }
}
fn rtt(path: &Value) -> String {
    path["rtt_us"]
        .as_u64()
        .map_or("-".into(), |us| format!("{:.2}ms", us as f64 / 1000.0))
}
