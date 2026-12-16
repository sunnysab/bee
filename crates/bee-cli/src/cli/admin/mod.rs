//! CLI routing and arguments for typed local management.
mod client;
mod epoch;
mod governance;
mod operations;
mod peering;

use self::client::Client;
use bee_node::management_rpc::{ActionDto, decode};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::ExitCode,
};

const BAD: &str = "MANAGEMENT_BAD_ARGUMENTS";
const RESPONSE: &str = "MANAGEMENT_BAD_RESPONSE";
const TIMEOUT: u32 = 30_000;
const REQUEST_LIMIT: usize = 64 * 1024;
type Result<T, E = CliError> = std::result::Result<T, E>;

#[derive(Debug)]
struct CliError(String, u8);
impl From<&str> for CliError {
    fn from(value: &str) -> Self {
        Self(value.into(), if value == BAD { 2 } else { 1 })
    }
}
impl From<bee_core::Error> for CliError {
    fn from(value: bee_core::Error) -> Self {
        Self(value.to_string(), 1)
    }
}
impl From<std::io::Error> for CliError {
    fn from(value: std::io::Error) -> Self {
        Self(value.to_string(), 1)
    }
}

struct Args<'a> {
    words: Vec<&'a str>,
    switches: BTreeSet<&'a str>,
    options: BTreeMap<&'a str, &'a str>,
}
impl<'a> Args<'a> {
    fn parse(args: &'a [String]) -> Result<(Client, Self)> {
        let mut parsed = Self {
            words: Vec::new(),
            switches: BTreeSet::new(),
            options: BTreeMap::new(),
        };
        let mut iter = args.iter().map(String::as_str);
        while let Some(word) = iter.next() {
            match word {
                "--json"
                | "--initialize"
                | "--clear-denial"
                | "--wait"
                | "--scope-network"
                | "--relay"
                | "--data"
                | "--durable"
                | "--require-materialized"
                | "--new-rule"
                | "--permanent" => {
                    if !parsed.switches.insert(word) {
                        return Err(BAD.into());
                    }
                }
                option if option.starts_with("--") => {
                    let value = iter
                        .next()
                        .filter(|value| {
                            (option == "--key" || !value.starts_with('-')) && !value.is_empty()
                        })
                        .ok_or(BAD)?;
                    if parsed.options.insert(option, value).is_some() {
                        return Err(BAD.into());
                    }
                }
                value if !value.starts_with('-') => parsed.words.push(value),
                _ => return Err(BAD.into()),
            }
        }
        let client = Connection {
            admin_key: parsed.take("--admin-key").map(PathBuf::from),
            socket: parsed.take("--socket").map(PathBuf::from),
            json: parsed.flag("--json"),
        }
        .client()?;
        Ok((client, parsed))
    }
    fn take(&mut self, key: &str) -> Option<&'a str> {
        self.options.remove(key)
    }
    fn get(&mut self, key: &str) -> Result<&'a str> {
        Ok(self.take(key).ok_or(BAD)?)
    }
    fn flag(&mut self, key: &str) -> bool {
        self.switches.remove(key)
    }
    fn page(&mut self, params: &mut serde_json::Value) -> Result<()> {
        if let Some(value) = self.take("--limit") {
            let limit: u8 = number(value)?;
            if !(1..=100).contains(&limit) {
                return Err(BAD.into());
            }
            params["limit"] = json!(limit);
        }
        if let Some(cursor) = self.take("--cursor") {
            params["cursor"] = json!(cursor);
        }
        Ok(())
    }
    fn finish(&self) -> Result<()> {
        if self.switches.is_empty() && self.options.is_empty() {
            Ok(())
        } else {
            Err(BAD.into())
        }
    }
}

fn check_hex<const N: usize>(text: &str) -> Result<()> {
    decode::<N>(text).map(|_| ()).map_err(|_| BAD.into())
}
fn number<T: std::str::FromStr>(value: &str) -> Result<T> {
    value.parse().map_err(|_| BAD.into())
}
fn timeout(args: &mut Args<'_>) -> Result<u32> {
    let value = args
        .take("--timeout")
        .map(number)
        .transpose()?
        .unwrap_or(TIMEOUT);
    if value > TIMEOUT {
        return Err(BAD.into());
    }
    Ok(value)
}
fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(BAD.into());
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(CliError("MANAGEMENT_INPUT_TOO_LARGE".into(), 2));
    }
    Ok(bytes)
}

fn run_command(client: &Client, mut args: Args<'_>) -> Result<()> {
    let words = std::mem::take(&mut args.words);
    let read = match words.as_slice() {
        ["config", "get"] => Some("config.get"),
        ["governance", "head"] => Some("management.head"),
        ["node", "stop"] => {
            args.finish()?;
            return client.output_mutation(&client.write("node.stop", json!({}), None)?);
        }
        _ => None,
    };
    if let Some(method) = read {
        args.finish()?;
        return client.output(&client.call(method, json!({}))?);
    }
    let listing = match words.as_slice() {
        ["governance", "commits"] => Some("management.commits"),
        ["member", "list"] => Some("members.list"),
        ["acl", "list"] => Some("acl.rules"),
        ["ipam", "pools"] => Some("ipam.pools"),
        ["ipam", "claims"] => Some("ipam.claims"),
        ["ipam", "addresses"] => Some("ipam.addresses"),
        ["connectivity", "list"] => Some("management.connectivity_policies"),
        ["firewall", "list"] => Some("management.firewall_rules"),
        _ => None,
    };
    if let Some(method) = listing {
        args.finish()?;
        return client.output(&client.all(method)?.value());
    }
    let result = match words.as_slice() {
        ["node", "peers" | "paths"] => {
            args.finish()?;
            return client.peers(words[1] == "paths");
        }
        ["node", "disconnect", node] => {
            check_hex::<32>(node)?;
            args.finish()?;
            let result = client.write("node.disconnect", json!({"peer":node}), None)?;
            return client.output_mutation(&result);
        }
        ["config", command @ ("validate" | "reload"), path] => {
            let durable = *command == "reload" && args.flag("--durable");
            let generation = args.take("--base-generation");
            args.finish()?;
            let value =
                bee_node::toml_config::value_tree(&read_bounded(Path::new(path), 64 * 1024)?)
                    .map_err(|_| BAD)?;
            let generation = match generation {
                Some(generation) => json!(number::<u64>(generation)?.to_string()),
                None => client.call("config.get", json!({}))?["generation"].clone(),
            };
            let mut params = json!({"base_generation":generation,"patch":value});
            if *command == "reload" {
                params["durable"] = json!(durable);
                let result = client.write("config.reload", params, None)?;
                return client.output_mutation(&result);
            }
            client.call("config.validate", params)?
        }
        ["config", "reload-status", id] => {
            args.finish()?;
            client.call("config.reload_status", json!({"reload_id":id}))?
        }
        ["governance", "op-status", id] => {
            check_hex::<32>(id)?;
            args.finish()?;
            client.call("management.op_status", json!({"op_id":id}))?
        }
        ["governance", "wait", id] => {
            let timeout = timeout(&mut args)?;
            let materialized = args.flag("--require-materialized");
            args.finish()?;
            client.wait(id, timeout, materialized)?
        }
        ["audit", "list"] => {
            let mut params = json!({});
            // 三个可选参数都只在显式给出时按原值转发，缺省时不补默认值。
            if let Some(value) = args.take("--after-seq") {
                if number::<u64>(value)?.to_string() != value {
                    return Err(BAD.into());
                }
                params["after_seq"] = json!(value);
            }
            args.page(&mut params)?;
            args.finish()?;
            // 只取一页：原样打印 items、view 和 next_cursor，不续页。
            client.call("audit.list", params)?
        }
        ["guest", "grants"] => {
            let resource = args.get("--resource")?;
            check_hex::<16>(resource)?;
            let mut params = json!({"resource":resource});
            args.page(&mut params)?;
            args.finish()?;
            // 只取一页：原样打印 items、view 和 next_cursor，不续页。
            client.call("guest.grant_status", params)?
        }
        ["guest", "bindings"] => {
            let resource = args.get("--resource")?;
            check_hex::<16>(resource)?;
            args.finish()?;
            client.call("guest.status", json!({"resource":resource}))?
        }
        ["acl", "evaluate", subject, resource] => {
            check_hex::<32>(subject)?;
            check_hex::<16>(resource)?;
            args.finish()?;
            client.call(
                "acl.evaluate",
                json!({"subject":subject,"resource":resource}),
            )?
        }
        ["network", "export"] => {
            let output = args.take("--output");
            args.finish()?;
            let (text, view) = client.export()?;
            if let Some(path) = output {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)?;
                file.write_all(text.as_bytes())?;
                json!({"output":path,"view":view})
            } else if client.json {
                json!({"toml":text,"view":view})
            } else {
                write!(std::io::stdout().lock(), "{text}")?;
                return Ok(());
            }
        }
        ["network", "plan", file] => {
            args.finish()?;
            let (plan, view) = client.plan(Path::new(file))?;
            if !client.json {
                write!(std::io::stdout().lock(), "{}", plan.summary)?;
                return Ok(());
            }
            json!({"view":view,"summary":plan.summary,"actions":plan.actions.into_iter().map(ActionDto::from).collect::<Vec<_>>()})
        }
        ["network", "apply", file] => return governance::write_network(client, &mut args, file),
        ["governance", "grant-capability" | "revoke-capability"] => {
            return governance::mutate(client, &mut args, &words);
        }
        ["member", "add" | "remove"]
        | ["firewall", "set" | "remove"]
        | ["acl", "put" | "remove" | "put-packet" | "remove-packet"]
        | ["ipam", "set-pool" | "reserve" | "release"]
        | ["connectivity", "set"] => {
            return governance::mutate(client, &mut args, &words);
        }
        _ => return operations::run(client, &mut args, &words),
    };
    client.output(&result)
}

pub(super) fn peering(command: &str, args: &[String]) -> ExitCode {
    exit(Args::parse(args).and_then(|(client, mut args)| {
        if !args.words.is_empty() {
            return Err(BAD.into());
        }
        match command {
            "transit-issue" => peering::issue(&client, &mut args),
            "observation" => peering::observe(&client, &mut args),
            "approve" | "transit-approve" | "transit-revoke" => {
                governance::mutate(&client, &mut args, &["peering", command])
            }
            _ => Err(BAD.into()),
        }
    }))
}

pub(super) fn dispatch(args: &[String]) -> ExitCode {
    // The epoch tools read the governance file directly, so they work with no socket and on
    // a stopped member. They must run before `Args::parse`, which requires a socket path.
    let mut words = Vec::new();
    let mut rest = Vec::new();
    let mut skipping = true;
    let mut iter = args.iter();
    while let Some(word) = iter.next() {
        if skipping && matches!(word.as_str(), "--json") {
            continue;
        }
        if skipping && matches!(word.as_str(), "--socket" | "--admin-key") {
            iter.next();
            continue;
        }
        skipping = false;
        if words.len() < 2 {
            words.push(word.as_str());
        } else {
            rest.push(word.clone());
        }
    }
    if let Some(exit) = epoch::dispatch(&words, &rest) {
        return exit;
    }
    exit(Args::parse(args).and_then(|(client, args)| run_command(&client, args)))
}

#[derive(clap::Args)]
pub(super) struct Connection {
    /// 本地控制入口
    #[arg(long, value_name = "PATH")]
    socket: Option<PathBuf>,
    /// 用于管理认证的身份文件
    #[arg(long, value_name = "FILE")]
    admin_key: Option<PathBuf>,
    /// 输出 JSON
    #[arg(long)]
    json: bool,
}

impl Connection {
    fn client(self) -> Result<Client> {
        let admin = self
            .admin_key
            .as_deref()
            .map(bee_node::identity::load)
            .transpose()?;
        let socket = self.socket.unwrap_or_else(|| {
            if admin.is_some() {
                PathBuf::from("/run/bee/home/admin.sock")
            } else {
                PathBuf::from(super::MEMBER_SOCKET)
            }
        });
        Ok(Client {
            socket,
            admin,
            json: self.json,
        })
    }
}

pub(super) enum Status {
    Node,
    Connectivity,
}

pub(super) fn read_status(status: Status, options: Connection) -> ExitCode {
    let method = match status {
        Status::Node => "node.status",
        Status::Connectivity => "connectivity.status",
    };
    exit(
        options
            .client()
            .and_then(|client| client.output(&client.call(method, json!({}))?)),
    )
}

fn exit(result: Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(CliError(message, code)) => {
            eprintln!("{message}");
            ExitCode::from(code)
        }
    }
}
