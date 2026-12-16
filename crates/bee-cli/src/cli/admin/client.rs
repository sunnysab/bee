//! 管理命令的分页、业务参数与结果展示。
use super::{CliError, RESPONSE, Result, check_hex, read_bounded};
use bee_core::{identity::Identity, management::OpId};
use bee_node::{
    management_rpc::{decode, hex},
    network_config::{self, NetworkConfig, NetworkPlan},
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, io::Write, path::Path};

pub(super) struct Client {
    pub(super) rpc: bee::Client,
    pub(super) json: bool,
}

impl Client {
    pub(super) fn call(&self, method: &str, params: Value) -> Result<Value> {
        self.rpc.call(method, params).map_err(Into::into)
    }

    pub(super) fn write(&self, method: &str, params: Value, key: Option<&str>) -> Result<Value> {
        self.rpc.write(method, params, key).map_err(Into::into)
    }

    pub(super) fn author_head(&self, author: &Identity, proof: &OpId) -> Result<Value> {
        let mut params = json!({"author_public":hex(&author.public())});
        if *proof != [0; 32] {
            params["capability_proof"] = json!(hex(proof));
        }
        self.call("management.head", params)
    }
    pub(super) fn all(&self, method: &str) -> Result<List> {
        let mut list = List {
            items: Vec::new(),
            view: Value::Null,
        };
        let mut cursor = Value::Null;
        // Upper bound covers the largest core history at the default page size.
        for page in 0..256 {
            let mut result = self.call(method, json!({"cursor":cursor,"limit":50}))?;
            let mut view = result["view"].take();
            if let Some(view) = view.as_object_mut() {
                view.remove("observed_at");
            }
            if page == 0 {
                list.view = view;
            } else if list.view != view {
                return Err("CURSOR_EXPIRED".into());
            }
            list.items
                .append(result["items"].as_array_mut().ok_or(RESPONSE)?);
            let next = result.get("next_cursor").ok_or(RESPONSE)?;
            if next.is_null() {
                return Ok(list);
            }
            if !next.is_string() || next == &cursor {
                return Err(RESPONSE.into());
            }
            cursor = next.clone();
        }
        Err("MANAGEMENT_PAGE_LIMIT".into())
    }
    pub(super) fn output(&self, value: &Value) -> Result<()> {
        crate::cli::output::write(value, self.json)?;
        Ok(())
    }
    pub(super) fn output_mutation(&self, value: &Value) -> Result<()> {
        self.output(value).map_err(|error| {
            let mut message = format!("MANAGEMENT_RESULT_UNDELIVERED: {}", error.0);
            for field in ["op_id", "reload_id", "rejoin_id", "run_id", "ticket_sha256"] {
                if let Some(id) = value[field].as_str() {
                    message.push_str(&format!(" ({field}={id})"));
                }
            }
            CliError(message, 4)
        })
    }
    pub(super) fn peers(&self, paths: bool) -> Result<()> {
        let list = self.all(if paths {
            "observability.paths"
        } else {
            "observability.neighbors"
        })?;
        if self.json {
            return self.output(&list.value());
        }
        let mut out = std::io::stdout().lock();
        if paths {
            writeln!(
                out,
                "PATH  PEER  TYPE  SCHEDULER  TRANSPORT  LOCAL  REMOTE  RTT"
            )?;
            for path in &list.items {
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
            writeln!(
                out,
                "NODE ID  ALIAS  NODE IPS  ENDPOINTS  ACTIVE PATHS  RTT"
            )?;
            for peer in &list.items {
                let paths = peer["active_paths"].as_array().ok_or(RESPONSE)?;
                let endpoints = peer["endpoints"].as_array().ok_or(RESPONSE)?;
                writeln!(
                    out,
                    "{}  {}  {},{}  {}  {}  {}",
                    display(peer, "node"),
                    display(peer, "alias"),
                    display(peer, "node_ipv4"),
                    display(peer, "node_ipv6"),
                    join(endpoints.iter().map(|e| e.as_str().unwrap_or("-"))),
                    join(paths.iter().map(|p| format!(
                        "{}/{} via {}",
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
    pub(super) fn wait(&self, id: &str, timeout: u32, materialized: bool) -> Result<Value> {
        check_hex::<32>(id)?;
        self.call(
            "management.wait_commit",
            json!({"op_id":id,"timeout_ms":timeout,"require_materialized":materialized}),
        )
        .map_err(|mut error| {
            error.0.push_str(&format!(
                " (OpId {id}; check with bee admin governance op-status)"
            ));
            error
        })
    }
    pub(super) fn export(&self) -> Result<(String, Value)> {
        let list = self.all("network.export")?;
        let text = list
            .items
            .iter()
            .map(|item| string(item, "toml"))
            .collect::<Result<String>>()?;
        Ok((text, list.view))
    }
    pub(super) fn plan(&self, source: &Path) -> Result<(NetworkPlan, Value)> {
        let desired = NetworkConfig::parse(&read_bounded(source, 2 * 1024 * 1024)?)?;
        let (export, view) = self.export()?;
        let current = NetworkConfig::parse(export.as_bytes())?;
        let rules = self.all("acl.rules")?;
        if view != rules.view {
            return Err("CURSOR_EXPIRED".into());
        }
        let mut node = BTreeMap::new();
        let mut packet = BTreeMap::new();
        for rule in rules.items {
            let map = match string(&rule, "kind")? {
                "node" => &mut node,
                "packet" => &mut packet,
                _ => return Err(RESPONSE.into()),
            };
            map.insert(
                string(&rule, "rule")?.parse().map_err(|_| RESPONSE)?,
                decode(string(&rule, "op")?).map_err(|_| RESPONSE)?,
            );
        }
        Ok((
            network_config::plan_network_declarations(&desired, &current, &node, &packet)?,
            view,
        ))
    }
}

pub(super) struct List {
    pub(super) items: Vec<Value>,
    view: Value,
}
impl List {
    pub(super) fn value(self) -> Value {
        json!({"items":self.items,"view":self.view,"next_cursor":null})
    }
}
pub(super) fn request_key(key: &str) -> Result<&str> {
    bee::Client::request_key(key).map_err(Into::into)
}

pub(super) fn string<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    Ok(value[field].as_str().ok_or(RESPONSE)?)
}
fn display<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field].as_str().unwrap_or("-")
}
fn join(items: impl Iterator<Item = impl AsRef<str>>) -> String {
    let text = items
        .map(|item| item.as_ref().to_owned())
        .collect::<Vec<_>>()
        .join(",");
    if text.is_empty() { "-".into() } else { text }
}
fn rtt(path: &Value) -> String {
    path["rtt_us"]
        .as_u64()
        .map_or("-".into(), |us| format!("{:.2}ms", us as f64 / 1000.0))
}
