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
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::ExitCode,
};

const BAD: &str = "MANAGEMENT_BAD_ARGUMENTS";
const RESPONSE: &str = "MANAGEMENT_BAD_RESPONSE";
const TIMEOUT: u32 = 30_000;
use bee_node::CONTROL_REQUEST_LIMIT as REQUEST_LIMIT;
type Result<T, E = CliError> = std::result::Result<T, E>;

#[derive(Debug)]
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
        if let bee::Error::Governance(reason) = value {
            use bee::GovernanceError::*;
            let hint = match reason {
                NotEnabled => "当前实例未启用治理，请核对实例和管理配置。",
                Unavailable => "治理状态不可用，请查看节点状态中的停写原因。",
                ViewUnavailable => "节点尚无可用的治理视图，请核对治理同步和路由状态。",
                MissingDependency => "前置操作尚未同步，请等待治理同步完成后重试。",
                StaleRule
                | MissingRuleParent
                | RuleRemoved
                | FirewallVersionConflict
                | PeeringVersionConflict
                | PathVersionConflict => "规则或策略版本不匹配，请重新查询后再提交。",
                UnknownMember | MemberRemoved => "成员不存在或已被移除，请核对节点 ID。",
                UnknownRule => "规则不存在，请核对规则 ID。",
                ClaimReleased => "地址预留已释放，请查询当前地址声明。",
                AlreadyRevoked => "委托授权已撤销。",
                NotAncestor => "只能撤销自身委托链中的授权。",
                PreviousMismatch | SnapshotConflict | StaleSnapshot => {
                    "治理历史不一致，请核对当前链头和快照。"
                }
                AuthorEquivocation | RootEquivocation => {
                    "检测到签名冲突，请停止写入并核对治理记录。"
                }
                AlreadySubmitted => "操作已提交，请按操作 ID 查询结果。",
                MemberDataDenied => "请检查双方的成员有效期和数据权限。",
                AclDenied => "请检查成员分组和显式访问规则。",
                InvalidProof | ProofRequired | ProofSubjectMismatch | ProofDepthExceeded => {
                    "请核对签名者、委托证明及授权链。"
                }
                ExpiredCapability | RevokedCapability => "授权已失效，请获取有效的委托证明。",
                AuthorIsolated => "签名者已被隔离，请检查治理冲突记录。",
                MissingPermission | ScopeForbidden | ScopeEscalation | MaskEscalation
                | TermEscalation | Denied => "请核对签名者权限、资源范围和授权期限。",
            };
            return Self(format!("{reason}  {hint}"), 3);
        }
        if let bee_core::Error::Capacity(reason) = value {
            use bee::CapacityError::*;
            let hint = match reason {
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
            return Self(format!("{reason}  {hint}"), 1);
        }
        if let bee_core::Error::Identifier(reason) = value {
            use bee_core::management::IdentifierError::*;
            let hint = match reason {
                MalformedOperation => "操作 ID 应为 64 位小写十六进制字符串",
                MalformedCommit => "提交 ID 应为 64 位小写十六进制字符串",
                MalformedClaim => "地址声明 ID 应为 64 位小写十六进制字符串",
                MalformedPool => "地址池 ID 应为 32 位小写十六进制字符串",
                MalformedRealm => "地址域 ID 应为 32 位小写十六进制字符串",
                MalformedResource => "资源 ID 应为 32 位小写十六进制字符串",
                ZeroClaim => "地址声明 ID 不能全为零",
                ZeroPool => "地址池 ID 不能全为零",
                ZeroRule => "规则 ID 不能全为零",
                MalformedRule => "规则 ID 应为 32 位小写十六进制字符串",
                ZeroRealm => "地址域 ID 不能全为零",
                ZeroResource => "资源 ID 不能全为零",
            };
            return Self(format!("{reason}  {hint}"), 2);
        }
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

    fn client(&mut self) -> Result<Client> {
        let options = super::endpoint::Connection {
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
        };
        let json = options.json;
        let rpc = options
            .connect()
            .map_err(|(message, code)| CliError(message, code))?;
        Ok(Client { rpc, json })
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
        ["governance", "commits"] => Some(bee::Collection::Commits),
        ["member", "list"] => Some(bee::Collection::Members),
        ["acl", "list"] => Some(bee::Collection::AclRules),
        ["ipam", "pools"] => Some(bee::Collection::Pools),
        ["ipam", "claims"] => Some(bee::Collection::Claims),
        ["ipam", "addresses"] => Some(bee::Collection::Addresses),
        ["connectivity", "list"] => Some(bee::Collection::ConnectivityPolicies),
        ["firewall", "list"] => Some(bee::Collection::FirewallRules),
        _ => None,
    };
    if let Some(collection) = listing {
        args.finish()?;
        return client.output(&client.rpc.list(collection)?.into());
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
            let id: OpId = id.parse()?;
            args.finish()?;
            client.call("management.op_status", json!({"op_id":id.to_string()}))?
        }
        ["governance", "wait", id] => {
            let timeout = timeout(&mut args)?;
            let materialized = args.flag("--require-materialized");
            args.finish()?;
            client.wait(id.parse()?, timeout, materialized)?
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
            let resource = resource.parse::<ResourceId>()?.to_string();
            let mut params = json!({"resource":resource});
            args.page(&mut params)?;
            args.finish()?;
            // 只取一页：原样打印 items、view 和 next_cursor，不续页。
            client.call("guest.grant_status", params)?
        }
        ["guest", "bindings"] => {
            let resource = args.get("--resource")?;
            let resource = resource.parse::<ResourceId>()?.to_string();
            args.finish()?;
            client.call("guest.status", json!({"resource":resource}))?
        }
        ["acl", "evaluate", subject, resource] => {
            check_hex::<32>(subject)?;
            let params = if let Some(node) = resource.strip_prefix("node:") {
                let destination = decode(node).map_err(|_| BAD)?;
                let id = bee_core::management::node_resource(&destination);
                json!({"subject":subject,"resource":id.to_string(),"target_node":node})
            } else {
                json!({"subject":subject,"resource":resource.parse::<ResourceId>()?.to_string()})
            };
            args.finish()?;
            client.call("acl.evaluate", params)?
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

pub(super) fn peering(command: &str, matches: &clap::ArgMatches) -> ExitCode {
    let mut args = Args::from_matches(matches);
    exit(args.client().and_then(|client| match command {
        "transit-issue" => peering::issue(&client, &mut args),
        "observation" => peering::observe(&client, &mut args),
        "approve" | "transit-approve" | "transit-revoke" => {
            governance::mutate(&client, &mut args, &["peering", command])
        }
        _ => Err(BAD.into()),
    }))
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
