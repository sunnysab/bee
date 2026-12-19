//! 在本地管理请求发出前解析业务字段。
mod client;
pub(super) mod commands;
mod display;
mod epoch;
mod governance;
mod operations;
mod peering;

use self::client::Client;
use bee_core::management::{OpId, ResourceId};
use bee_node::management_rpc::{ActionDto, decode};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

const BAD: &str = "MANAGEMENT_BAD_ARGUMENTS";
const RESPONSE: &str = "MANAGEMENT_BAD_RESPONSE";
const TIMEOUT: u32 = 30_000;
use bee_node::CONTROL_REQUEST_LIMIT as REQUEST_LIMIT;
type Result<T, E = CliError> = std::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct CliError(String, u8);

impl From<&str> for CliError {
    fn from(value: &str) -> Self {
        Self(value.into(), if value == BAD { 2 } else { 1 })
    }
}
impl From<bee::ClientError> for CliError {
    fn from(error: bee::ClientError) -> Self {
        let (message, code) = super::endpoint::client_failure(error);
        Self(message, code)
    }
}
impl From<bee_core::Error> for CliError {
    fn from(value: bee_core::Error) -> Self {
        if let bee_core::Error::Capacity(reason) = &value {
            use bee::CapacityError::*;
            let hint = match *reason {
                Governance(bee::CapacityKind::Table(table)) => {
                    format!("治理表 {} 已满，请核对当前配置。", table.name())
                }
                Governance(_) => "治理存储空间不足，请查看节点状态中的容量和停写原因。".to_owned(),
                NetworkConfig => {
                    "网络配置超过容量，请核对成员、地址预留和报文规则数量。".to_owned()
                }
                AddressState | AddressStore => {
                    "地址状态空间不足，请核对声明和保留的历史记录。".to_owned()
                }
                AddressOwners => "可用的地址持有人名额已满。".to_owned(),
                GuestLeases => "访客租约已满，请核对现有租约和有效期。".to_owned(),
            };
            return Self(format!("{value}  {hint}"), 1);
        }
        let exit = match &value {
            bee::Error::Governance(_) => 3,
            bee::Error::Identifier(_) => 2,
            bee::Error::OutcomeUnknown { .. } => 4,
            _ => 1,
        };
        let message = match super::diagnostic::hint(value.code()) {
            Some(hint) => format!("{value}  {hint}"),
            None => value.to_string(),
        };
        Self(message, exit)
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
    fn from_matches(matches: &'a clap::ArgMatches) -> Self {
        let mut args = Self {
            words: Vec::new(),
            switches: BTreeSet::new(),
            options: BTreeMap::new(),
        };
        for id in matches.ids() {
            let key = id.as_str();
            if !key.starts_with("--")
                || matches.value_source(key) != Some(clap::parser::ValueSource::CommandLine)
            {
                continue;
            }
            if let Ok(Some(true)) = matches.try_get_one::<bool>(key) {
                args.switches.insert(key);
            } else if let Some(value) = matches.get_one::<String>(key) {
                args.options.insert(key, value);
            }
        }
        for key in ["first", "second"] {
            if let Ok(Some(values)) = matches.try_get_many::<String>(key) {
                args.words.extend(values.map(String::as_str));
            }
        }
        args
    }

    fn connection(&mut self) -> Result<super::endpoint::Connection> {
        Ok(super::endpoint::Connection {
            admin_key: self.take("--admin-key").map(PathBuf::from),
            endpoint: super::Endpoint {
                socket: self.take("--socket").map(PathBuf::from),
                instance: self
                    .take("--instance")
                    .map(str::parse)
                    .transpose()
                    .map_err(|error: bee::network_registry::SelectionError| {
                        CliError(error.to_string(), 2)
                    })?,
            },
            json: self.flag("--json"),
        })
    }

    fn client(&mut self) -> Result<Client> {
        Client::connect(self.connection()?)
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
    fn page_inputs(&mut self) -> Result<(Option<&'a str>, Option<u8>)> {
        let limit = self
            .take("--limit")
            .map(|value| -> Result<u8> {
                let limit: u8 = number(value)?;
                if !(1..=100).contains(&limit) {
                    return Err(BAD.into());
                }
                Ok(limit)
            })
            .transpose()?;
        Ok((self.take("--cursor"), limit))
    }
    fn finish(&self) -> Result<()> {
        if self.switches.is_empty() && self.options.is_empty() {
            Ok(())
        } else {
            Err(BAD.into())
        }
    }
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
    let (file, _) = match bee_local_config::open_readonly(path) {
        Ok(file) => file,
        Err(bee_local_config::ConfigError::Invalid(_)) => return Err(BAD.into()),
        Err(bee_local_config::ConfigError::Io(error)) => return Err(error.into()),
    };
    read_limited(file, limit)
}

fn read_limited(mut file: std::fs::File, limit: usize) -> Result<Vec<u8>> {
    if !file.metadata()?.is_file() {
        return Err(BAD.into());
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(CliError("MANAGEMENT_INPUT_TOO_LARGE".into(), 2));
    }
    Ok(bytes)
}

fn run_command(client: &Client, mut args: Args<'_>) -> Result<()> {
    let words = std::mem::take(&mut args.words);
    match words.as_slice() {
        ["config", "get"] => {
            args.finish()?;
            return client.output(&Client::value(&client.rpc.config().get()?)?);
        }
        ["governance", "head"] => {
            args.finish()?;
            return client.output(&Client::value(&client.rpc.governance().head()?)?);
        }
        ["dns", "list"] => {
            let (cursor, limit) = args.page_inputs()?;
            args.finish()?;
            let mut params = json!({});
            if let Some(cursor) = cursor {
                params["cursor"] = json!(cursor);
            }
            if let Some(limit) = limit {
                params["limit"] = json!(limit);
            }
            return client.output(&client.rpc.call(bee::Method::ManagementDns, params)?);
        }
        ["node", "stop"] => {
            args.finish()?;
            return client.output_mutation(&Client::value(&client.rpc.node().stop()?)?);
        }
        _ => {}
    }
    if matches!(
        words.as_slice(),
        ["governance", "commits"]
            | ["member", "list"]
            | ["acl", "list"]
            | ["ipam", "pools"]
            | ["ipam", "claims"]
            | ["ipam", "addresses"]
            | ["connectivity", "list"]
            | ["firewall", "list"]
    ) {
        args.finish()?;
        let listing = match words.as_slice() {
            ["governance", "commits"] => Client::listing(&client.rpc.governance().commits()?)?,
            ["member", "list"] => Client::listing(&client.rpc.members().list()?)?,
            ["acl", "list"] => Client::listing(&client.rpc.acl().rules()?)?,
            ["ipam", "pools"] => Client::listing(&client.rpc.ipam().pools()?)?,
            ["ipam", "claims"] => Client::listing(&client.rpc.ipam().claims()?)?,
            ["ipam", "addresses"] => Client::listing(&client.rpc.ipam().addresses()?)?,
            ["connectivity", "list"] => Client::listing(&client.rpc.connectivity().policies()?)?,
            ["firewall", "list"] => Client::listing(&client.rpc.firewall().list()?)?,
            _ => unreachable!(),
        };
        return client.output(&listing);
    }
    let result = match words.as_slice() {
        ["node", "peers" | "paths"] => {
            args.finish()?;
            return client.peers(words[1] == "paths");
        }
        ["node", "disconnect", node] => {
            let peer = decode::<32>(node).map_err(|_| BAD)?;
            args.finish()?;
            let result = Client::value(&client.rpc.node().disconnect(&peer)?)?;
            return client.output_mutation(&result);
        }
        ["config", command @ ("validate" | "reload"), path] => {
            let durable = *command == "reload" && args.flag("--durable");
            let generation = args
                .take("--base-generation")
                .map(number::<u64>)
                .transpose()?;
            args.finish()?;
            let value = bee_local_config::toml_config::value_tree(&read_bounded(
                Path::new(path),
                64 * 1024,
            )?)
            .map_err(|_| BAD)?;
            let generation = match generation {
                Some(generation) => generation,
                None => client.rpc.config().get()?.generation,
            };
            if *command == "reload" {
                let result = client.rpc.config().reload(generation, value, durable)?;
                let result = Client::value(&result)?;
                return client.output_mutation(&result);
            }
            Client::value(&client.rpc.config().validate(generation, value)?)?
        }
        ["config", "reload-status", id] => {
            args.finish()?;
            Client::value(&client.rpc.config().reload_status(id)?)?
        }
        ["governance", "op-status", id] => {
            let id: OpId = id.parse()?;
            args.finish()?;
            Client::value(&client.rpc.governance().op_status(&id)?)?
        }
        ["governance", "wait", id] => {
            let timeout = timeout(&mut args)?;
            let materialized = args.flag("--require-materialized");
            args.finish()?;
            Client::value(&client.wait(id.parse()?, timeout, materialized)?)?
        }
        ["audit", "list"] => {
            // 三个可选参数都只在显式给出时按原值转发，缺省时不补默认值。
            let after_seq = match args.take("--after-seq") {
                Some(value) => {
                    let seq = number::<u64>(value)?;
                    if seq.to_string() != value {
                        return Err(BAD.into());
                    }
                    Some(seq)
                }
                None => None,
            };
            let (cursor, limit) = args.page_inputs()?;
            args.finish()?;
            let page = client.rpc.audit().page(after_seq, cursor, limit)?;
            Client::value(&page)?
        }
        ["guest", "grants"] => {
            let resource = args.get("--resource")?;
            let resource = resource.parse::<ResourceId>()?;
            let (cursor, limit) = args.page_inputs()?;
            args.finish()?;
            let page = client
                .rpc
                .guest()
                .grant_status_page(resource.as_bytes(), cursor, limit)?;
            Client::value(&page)?
        }
        ["guest", "bindings"] => {
            let resource = args.get("--resource")?;
            let resource = resource.parse::<ResourceId>()?;
            args.finish()?;
            Client::value(&client.rpc.guest().status(resource.as_bytes())?)?
        }
        ["acl", "evaluate", subject, resource] => {
            let subject = decode::<32>(subject).map_err(|_| BAD)?;
            let (resource, target_node) = if let Some(node) = resource.strip_prefix("node:") {
                let destination = decode(node).map_err(|_| BAD)?;
                let id = bee_core::management::node_resource(&destination);
                (id, Some(destination))
            } else {
                (resource.parse::<ResourceId>()?, None)
            };
            args.finish()?;
            Client::value(
                &client
                    .rpc
                    .acl()
                    .evaluate(&subject, &resource, target_node.as_ref())?,
            )?
        }
        ["network", "export"] => {
            let output = args.take("--output");
            args.finish()?;
            let (text, view) = client.export()?;
            if let Some(path) = output {
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(path)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
                }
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
                display::network_plan(&mut std::io::stdout().lock(), &plan.summary)?;
                return Ok(());
            }
            json!({"view":view,"summary":plan.summary,"actions":plan.actions.into_iter().map(ActionDto::from).collect::<Vec<_>>()})
        }
        ["network", "apply", file] => return governance::write_network(client, &mut args, file),
        ["governance", "grant-capability" | "revoke-capability"] => {
            return governance::mutate(client, &mut args, &words);
        }
        ["member", "add" | "remove"]
        | [
            "dns",
            "set-domain" | "set-node" | "set-service" | "remove-node" | "remove-service"
            | "set-alias" | "remove-alias",
        ]
        | ["firewall", "set" | "remove"]
        | [
            "acl",
            "set-default" | "put" | "remove" | "put-packet" | "remove-packet",
        ]
        | ["ipam", "set-pool" | "reserve" | "release"]
        | ["connectivity", "set"] => {
            return governance::mutate(client, &mut args, &words);
        }
        _ => return operations::run(client, &mut args, &words),
    };
    client.output(&result)
}

pub(super) fn peering(command: &str, matches: &clap::ArgMatches) -> ExitCode {
    let mut args = Args::from_matches(matches);
    if matches!(command, "observation" | "transit-issue") {
        return exit(args.connection().and_then(|connection| match command {
            "transit-issue" => peering::issue(connection, &mut args),
            "observation" => peering::observe(connection, &mut args),
            _ => unreachable!(),
        }));
    }
    exit(args.client().and_then(|client| match command {
        "approve" | "transit-approve" | "transit-revoke" => {
            governance::mutate(&client, &mut args, &["peering", command])
        }
        _ => Err(BAD.into()),
    }))
}

fn multicast_resource(mut args: Args<'_>) -> Result<()> {
    use bee_core::multicast::authorization::{MulticastRole, grant_resource};
    use std::net::IpAddr;

    let role = match args.get("--role")? {
        "publish" => MulticastRole::Publish,
        "subscribe" => MulticastRole::Subscribe,
        "relay" => MulticastRole::Relay,
        _ => return Err(BAD.into()),
    };
    let domain: u32 = number(args.get("--domain")?)?;
    let group: IpAddr = number(args.get("--group")?)?;
    let source = match args.get("--source")? {
        "any" => None,
        value => Some(number::<IpAddr>(value)?),
    };
    let json = args.flag("--json");
    args.finish()?;
    if domain == 0
        || group.is_unspecified()
        || matches!(group, IpAddr::V6(address) if !address.is_multicast())
        || source.is_some_and(|source| {
            source.is_ipv4() != group.is_ipv4()
                || source.is_unspecified()
                || source.is_multicast()
                || matches!(source, IpAddr::V4(address) if address.is_broadcast())
        })
    {
        return Err(BAD.into());
    }
    let resource = grant_resource(role, domain, group, source);
    if json {
        println!("{}", serde_json::json!({"resource": resource.to_string()}));
    } else {
        println!("{resource}");
    }
    Ok(())
}

pub(super) fn dispatch(matches: &clap::ArgMatches) -> ExitCode {
    let Some((domain, group)) = matches.subcommand() else {
        return super::bad_arguments();
    };
    let Some((action, leaf)) = group.subcommand() else {
        return super::bad_arguments();
    };
    let mut args = Args::from_matches(leaf);
    // 离线轮换必须能在成员停机时使用，不加载管理员身份或连接控制入口。
    if domain == "governance" && action.starts_with("epoch-") {
        return epoch::dispatch(action, args);
    }
    if domain == "acl" && action == "multicast-resource" {
        return exit(multicast_resource(args));
    }
    args.words.splice(..0, [domain, action]);
    exit(args.client().and_then(|client| run_command(&client, args)))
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
