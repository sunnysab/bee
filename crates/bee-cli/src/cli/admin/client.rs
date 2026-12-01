//! Local typed RPC transport, pagination, and result delivery.
use super::{BAD, CliError, REQUEST_LIMIT, RESPONSE, Result, check_hex, read_bounded};
use bee_core::{identity::Identity, management::OpId};
use bee_node::{
    management_rpc::{decode, hex},
    network_config::{self, NetworkConfig, NetworkPlan},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::Write,
    path::{Path, PathBuf},
};

pub(super) struct Client {
    pub(super) socket: PathBuf,
    pub(super) admin: Option<Identity>,
    pub(super) json: bool,
}

impl Client {
    pub(super) fn call(&self, method: &str, params: Value) -> Result<Value> {
        self.exchange(json!({"v":1,"id":"bee-cli","method":method,"params":params}))
    }

    pub(super) fn write(&self, method: &str, params: Value, key: Option<&str>) -> Result<Value> {
        let generated;
        let key = match key {
            Some(key) => request_key(key)?,
            None => {
                generated = hex(&bee_core::random::<16>()?);
                &generated
            }
        };
        let request =
            json!({"v":1,"id":"bee-cli","method":method,"params":params,"idempotency_key":key});
        self.exchange(request).map_err(|mut error| {
            if error.1 == 4 {
                error
                    .0
                    .push_str(&format!(" (method={method}, key={key:?})"));
            }
            error
        })
    }

    fn exchange(&self, request: Value) -> Result<Value> {
        let request = request.to_string();
        if request.len() >= REQUEST_LIMIT {
            return Err(CliError("MANAGEMENT_REQUEST_TOO_LARGE".into(), 2));
        }
        let response = match &self.admin {
            Some(admin) => bee_node::service::runtime::control_admin(&self.socket, &request, admin),
            None => bee_node::service::runtime::control(&self.socket, &request),
        }
        .map_err(|error| {
            let code = if matches!(error, bee_core::Error::Invalid("CONTROL_RESULT_UNKNOWN")) {
                4
            } else {
                1
            };
            CliError(format!("MANAGEMENT_CONTROL_FAILED: {error}"), code)
        })?;
        if response["v"] != 1 {
            return Err(RESPONSE.into());
        }
        if response.get("id") == Some(&Value::Null)
            && response.get("result").is_none()
            && response["error"]["code"] == "UNAUTHENTICATED"
        {
            let message = string(&response["error"], "message").unwrap_or("");
            return Err(CliError(
                format!("MANAGEMENT_REJECTED: UNAUTHENTICATED {message}"),
                3,
            ));
        }
        if response["id"] != "bee-cli" {
            return Err(RESPONSE.into());
        }
        let Value::Object(mut response) = response else {
            return Err(RESPONSE.into());
        };
        match (response.remove("result"), response.remove("error")) {
            (Some(result), None) if result.is_object() => Ok(result),
            (None, Some(error)) => {
                let code = string(&error, "code")?;
                let message = string(&error, "message").unwrap_or("");
                if code == "RESULT_UNKNOWN" {
                    Err(CliError(format!("MANAGEMENT_RESULT_UNKNOWN: {message}"), 4))
                } else {
                    Err(CliError(
                        format!("MANAGEMENT_REJECTED: {code} {message}"),
                        3,
                    ))
                }
            }
            _ => Err(RESPONSE.into()),
        }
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
        let text = if self.json {
            serde_json::to_string(value)
        } else {
            serde_json::to_string_pretty(value)
        }
        .map_err(|_| RESPONSE)?;
        writeln!(std::io::stdout().lock(), "{text}")?;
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
                decode(string(&rule, "rule")?)?,
                decode(string(&rule, "op")?)?,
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
    if (16..=128).contains(&key.len()) && key.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
        Ok(key)
    } else {
        Err(BAD.into())
    }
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
