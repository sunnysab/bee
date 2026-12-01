//! Local typed management client. Identity keys stay in this process.
use bee_core::{identity::Identity, management::*};
use bee_node::{
    journal::Journal,
    management_rpc::{ActionDto, OpDto, PrepareOp, decode, hex, signing_input_base64},
    network_config::{self, Cidr, NetworkConfig, NetworkPlan, PacketAclSpec},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

const BAD: &str = "MANAGEMENT_BAD_ARGUMENTS";
const RESPONSE: &str = "MANAGEMENT_BAD_RESPONSE";
const TIMEOUT: u32 = 30_000;
type Result<T> = std::result::Result<T, CliError>;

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

/// 顶层只给可粘贴的示例和分组名，完整 typed 选项见各命令的 `--help`。
pub const USAGE: &str =
    "Management: node, peers, config, mgmt, audit, member, acl, ipam, policy, network
  bee --admin-key FILE member list
  bee node status  same command as bee status
";

pub const HELP: &str = "Typed management (Linux):
  bee [--socket PATH] [--admin-key FILE] [--json] status|node status
  bee node disconnect NODE|stop
  bee peers | bee peer ls | bee ls | bee paths
  bee config get|validate PATCH.toml|reload PATCH.toml [--durable]|reload-status ID
  bee mgmt head|commits|op-status ID|wait ID [--timeout MS] [--require-materialized]
  bee --admin-key FILE mgmt guest-grants --resource HEX [--limit N] [--cursor TOKEN]
  bee --admin-key FILE mgmt guest-status --resource HEX
  bee --admin-key FILE audit list [--after-seq N] [--limit N] [--cursor TOKEN]
  bee --admin-key FILE member list|add --node HEX [--relay] [--data] [--expires SECONDS]|remove --node HEX
  bee acl list|evaluate SUBJECT RESOURCE
  bee acl put --rule ID --subject HEX --resource ID --effect allow|deny
  bee acl put-packet --rule ID --priority N --src SELECTOR --dst SELECTOR --proto PROTO --effect allow|deny
  bee acl remove|remove-packet --rule ID [--expected OP_ID]
  bee ipam pools|addresses|claims
  bee ipam set-pool --pool ID --cidr CIDR [--kind member|guest] --lease-secs N
  bee ipam reserve --claim ID --pool ID --node HEX --address IP [--generation N]
  bee ipam release --claim ID
  bee policy connectivity list|set HEX --mapping true|false --dht off|lookup|announce
  bee network status|export [--output FILE]|plan FILE|apply FILE
Governance writes need --signer FILE; its public key must match the admin key when --admin-key is used.
Optional governance arguments: --proof OP_ID, --wait.
Packet selectors are any, a CIDR, or node:HEX; optional --src-ports and --dst-ports take a port or range.
audit list requires network-wide DELEGATE_ADMIN and prints one page; --after-seq is canonical decimal, --limit is 1..=100, --cursor continues from next_cursor.
guest-grants prints one page of guest grant declarations on that resource; guest-status prints the local bindings installed for it.
Both need resource-level MANAGE_ACL, print no credentials, and mean neither a guest session nor connectivity.
With --admin-key the default socket is /run/bee/admin.sock; otherwise it is /run/bee/member.sock.
The CLI does not select a governance root; --socket overrides the default.
";

pub fn requested(args: &[String]) -> bool {
    let mut index = 0;
    while let Some(arg) = args.get(index) {
        match arg.as_str() {
            "--json" => index += 1,
            "--socket" | "--admin-key" => index += 2,
            "member" => {
                return args.iter().any(|arg| arg == "--admin-key")
                    && args
                        .get(index + 1)
                        .is_some_and(|word| matches!(word.as_str(), "list" | "add" | "remove"));
            }
            "status" => return true,
            "node" | "peers" | "peer" | "ls" | "paths" | "config" | "mgmt" | "network" | "acl"
            | "ipam" | "policy" | "connectivity" | "audit" => return true,
            _ => return false,
        }
    }
    false
}

struct Client {
    socket: PathBuf,
    admin: Option<Identity>,
    json: bool,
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
                | "--wait"
                | "--relay"
                | "--data"
                | "--durable"
                | "--require-materialized" => {
                    if !parsed.switches.insert(word) {
                        return Err(BAD.into());
                    }
                }
                option if option.starts_with("--") => {
                    let value = iter
                        .next()
                        .filter(|value| !value.starts_with('-') && !value.is_empty())
                        .ok_or(BAD)?;
                    if parsed.options.insert(option, value).is_some() {
                        return Err(BAD.into());
                    }
                }
                value if !value.starts_with('-') => parsed.words.push(value),
                _ => return Err(BAD.into()),
            }
        }
        let admin = parsed
            .take("--admin-key")
            .map(|path| bee_node::identity::load(Path::new(path)))
            .transpose()?;
        let socket = parsed
            .take("--socket")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(if admin.is_some() {
                    "/run/bee/admin.sock"
                } else {
                    "/run/bee/member.sock"
                })
            });
        let json = parsed.flag("--json");
        Ok((
            Client {
                socket,
                admin,
                json,
            },
            parsed,
        ))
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
    fn finish(&self) -> Result<()> {
        if self.switches.is_empty() && self.options.is_empty() {
            Ok(())
        } else {
            Err(BAD.into())
        }
    }
}

impl Client {
    fn call(&self, method: &str, params: Value) -> Result<Value> {
        let mut request = json!({"v":1,"id":"bee-cli","method":method,"params":params});
        if matches!(
            method,
            "management.submit_op" | "config.reload" | "node.stop" | "node.disconnect"
        ) {
            request["idempotency_key"] = json!(hex(&bee_core::random::<16>()?));
        }
        let request = request.to_string();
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
        match (response.get("result"), response.get("error")) {
            (Some(result), None) if result.is_object() => Ok(result.clone()),
            (None, Some(error)) => {
                let code = string(error, "code")?;
                let message = string(error, "message").unwrap_or("");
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
    fn author_head(&self, author: &Identity, proof: &OpId) -> Result<Value> {
        let mut params = json!({"author_public":hex(&author.public())});
        if *proof != [0; 32] {
            params["capability_proof"] = json!(hex(proof));
        }
        self.call("management.head", params)
    }
    fn all(&self, method: &str) -> Result<List> {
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
    fn output(&self, value: &Value) -> Result<()> {
        let text = if self.json {
            serde_json::to_string(value)
        } else {
            serde_json::to_string_pretty(value)
        }
        .map_err(|_| RESPONSE)?;
        writeln!(std::io::stdout().lock(), "{text}")?;
        Ok(())
    }
    fn output_mutation(&self, value: &Value) -> Result<()> {
        self.output(value).map_err(|error| {
            let mut message = format!("MANAGEMENT_RESULT_UNDELIVERED: {}", error.0);
            for field in ["op_id", "reload_id"] {
                if let Some(id) = value[field].as_str() {
                    message.push_str(&format!(" ({field}={id})"));
                }
            }
            CliError(message, 4)
        })
    }
    fn peers(&self, paths: bool) -> Result<()> {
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
    fn wait(&self, id: &str, timeout: u32, materialized: bool) -> Result<Value> {
        check_hex::<32>(id)?;
        self.call(
            "management.wait_commit",
            json!({"op_id":id,"timeout_ms":timeout,"require_materialized":materialized}),
        )
        .map_err(|mut error| {
            error
                .0
                .push_str(&format!(" (OpId {id}; check with bee mgmt op-status)"));
            error
        })
    }
    fn export(&self) -> Result<(String, Value)> {
        let list = self.all("network.export")?;
        let text = list
            .items
            .iter()
            .map(|item| string(item, "toml"))
            .collect::<Result<String>>()?;
        Ok((text, list.view))
    }
    fn plan(&self, source: &Path) -> Result<(NetworkPlan, Value)> {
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

struct List {
    items: Vec<Value>,
    view: Value,
}
impl List {
    fn value(self) -> Value {
        json!({"items":self.items,"view":self.view,"next_cursor":null})
    }
}
fn string<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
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
fn check_hex<const N: usize>(text: &str) -> Result<()> {
    decode::<N>(text).map(|_| ()).map_err(|_| BAD.into())
}
fn number<T: std::str::FromStr>(value: &str) -> Result<T> {
    value.parse().map_err(|_| BAD.into())
}
fn term(value: Option<&str>) -> Result<u64> {
    match value {
        None | Some("permanent") => Ok(PERMANENT),
        Some(value) => number(value),
    }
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
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(BAD.into());
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err("CONFIG_TOO_LARGE".into());
    }
    Ok(bytes)
}

struct SigningOptions<'a> {
    signer: &'a str,
    proof: [u8; 32],
    wait: bool,
    timeout: u32,
}
impl<'a> SigningOptions<'a> {
    fn parse(args: &mut Args<'a>) -> Result<Self> {
        let signer = args.get("--signer")?;
        if args.take("--authority-root").is_some() {
            return Err(BAD.into());
        }
        let proof = args
            .take("--proof")
            .map(decode)
            .transpose()?
            .unwrap_or_default();
        let wait = args.flag("--wait");
        let timeout = timeout(args)?;
        Ok(Self {
            signer,
            proof,
            wait,
            timeout,
        })
    }
    fn open(self, client: &Client) -> Result<Writer> {
        let author = bee_node::identity::load(Path::new(self.signer))?;
        if client
            .admin
            .as_ref()
            .is_some_and(|admin| admin.public() != author.public())
        {
            return Err("MANAGEMENT_SIGNER_ADMIN_MISMATCH".into());
        }
        let head = client.author_head(&author, &self.proof)?;
        let network = decode(string(&head, "network")?)?;
        let epoch = number(string(&head, "epoch")?)?;
        if self.proof == [0; 32] && author.public() != decode(string(&head, "governance_public")?)?
        {
            return Err("Delegated signing requires --proof OP_ID".into());
        }
        let journal_path = format!("{}.bee-{}-{epoch}.sequence", self.signer, hex(&network));
        let journal = Journal::open(Path::new(&journal_path), network, author.id())?;
        Ok(Writer {
            author,
            head,
            network,
            epoch,
            journal,
            proof: self.proof,
            wait: self.wait,
            timeout: self.timeout,
        })
    }
}
struct Writer {
    author: Identity,
    head: Value,
    network: [u8; 32],
    epoch: u64,
    journal: Journal,
    proof: OpId,
    wait: bool,
    timeout: u32,
}
impl Writer {
    fn submit(&mut self, client: &Client, action: Action, wait: bool) -> Result<(String, Value)> {
        let issued = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "CLOCK_UNAVAILABLE")?
            .as_secs();
        let mut parents = BTreeSet::new();
        if self.proof != [0; 32] {
            parents.insert(self.proof);
        }
        match &action {
            Action::RemoveAclRule(remove) => {
                parents.insert(remove.expected);
            }
            Action::RemovePacketAclRule(remove) => {
                parents.insert(remove.expected);
            }
            _ => {}
        }
        let claims = Claims {
            network: self.network,
            epoch: self.epoch,
            author_seq: self
                .journal
                .reserve_at_least(number(string(&self.head, "next_author_seq")?)?)?,
            issued,
            expires: PERMANENT,
            capability_proof: self.proof,
            parents: parents.into_iter().collect(),
        };
        let prepare = PrepareOp {
            claims: claims.into(),
            author_public: self.author.public().into(),
            action: action.into(),
        };
        let prepared = client.call("management.prepare_op", json!(prepare))?;
        let mut op = prepare.into_unsigned();
        let input = op.signing_input()?;
        if string(&prepared, "signing_input_base64")? != signing_input_base64(&input) {
            return Err("MANAGEMENT_SIGNING_INPUT_MISMATCH".into());
        }
        op.signature = self.author.sign(&input);
        let id = hex(&op.id()?);
        let params =
            json!({"op":OpDto::from(op),"prepare_token":string(&prepared,"prepare_token")?});
        let mut result = client
            .call("management.submit_op", params)
            .map_err(|mut error| {
                error.0.push_str(&format!(" (OpId {id})"));
                error
            })?;
        if result["op_id"] != id {
            return Err(CliError(format!("{RESPONSE} (OpId {id})"), 1));
        }
        if !self.has_root() && result["committed"] != true {
            eprintln!("Proposal {id} queued; waiting on an external governance root to commit it.");
            result["external_root_required"] = json!(true);
        }
        if wait {
            result = client.wait(&id, self.timeout, false)?;
        }
        Ok((id, result))
    }
    fn has_root(&self) -> bool {
        self.head["local_root"] == true
    }
}

fn packet_action(args: &mut Args<'_>) -> Result<Action> {
    let proto = args.get("--proto")?;
    let proto = proto
        .parse::<u8>()
        .map_or_else(|_| json!(proto), |p| json!(p));
    let mut spec = json!({ "rule":args.get("--rule")?,"priority":number::<u16>(args.get("--priority")?)?,
        "src":args.get("--src")?,"dst":args.get("--dst")?,"proto":proto,"effect":args.get("--effect")?,
        "valid_until":term(args.take("--valid-until"))?.to_string() });
    for (flag, field) in [("--src-ports", "src_ports"), ("--dst-ports", "dst_ports")] {
        if let Some(value) = args.take(flag) {
            spec[field] = value
                .parse::<u16>()
                .map_or_else(|_| json!(value), |port| json!(port));
        }
    }
    let spec: PacketAclSpec = serde_json::from_value(spec).map_err(|_| BAD)?;
    Ok(Action::PutPacketAclRule((&spec).into()))
}

fn governance_action(
    client: &Client,
    args: &mut Args<'_>,
    words: &[&str],
    head: &Value,
) -> Result<Action> {
    let action = match words {
        ["member", "add"] => {
            json!({"type":"add_member","node":args.get("--node")?,"relay":args.flag("--relay"),"data":args.flag("--data"),"expires":term(args.take("--expires"))?.to_string()})
        }
        ["member", "remove"] => json!({"type":"remove_member","node":args.get("--node")?}),
        ["acl", "put"] => {
            json!({"type":"put_acl_rule","rule":args.get("--rule")?,"subject":args.get("--subject")?,"resource":args.get("--resource")?,
            "effect":args.get("--effect")?,"valid_until":term(args.take("--valid-until"))?.to_string()})
        }
        ["acl", "put-packet"] => return packet_action(args),
        ["acl", action @ ("remove" | "remove-packet")] => {
            let rule = args.get("--rule")?;
            check_hex::<16>(rule)?;
            let packet = *action == "remove-packet";
            let op = match args.take("--expected") {
                Some(id) => id.to_owned(),
                None => {
                    let list = client.all("acl.rules")?;
                    let kind = if packet { "packet" } else { "node" };
                    let row = list
                        .items
                        .iter()
                        .find(|row| row["kind"] == kind && row["rule"] == rule)
                        .ok_or("ACL_RULE_NOT_FOUND")?;
                    string(row, "op")?.to_owned()
                }
            };
            json!({"type":if packet {"remove_packet_acl_rule"} else {"remove_acl_rule"},"rule":rule,"expected":op})
        }
        ["ipam", "set-pool"] => {
            let cidr: Cidr = number(args.get("--cidr")?)?;
            let realm = args
                .take("--realm")
                .or_else(|| head["realm"].as_str())
                .ok_or(BAD)?;
            json!({"type":"set_ip_pool","pool":args.get("--pool")?,"realm":realm,"address":cidr.address(),"prefix_len":cidr.prefix_len(),
                "kind":args.take("--kind").unwrap_or("member"),"lease_secs":number::<u32>(args.get("--lease-secs")?)?})
        }
        ["ipam", "reserve"] => {
            let realm = args
                .take("--realm")
                .or_else(|| head["realm"].as_str())
                .ok_or(BAD)?;
            json!({"type":"reserve_address","claim":args.get("--claim")?,"realm":realm,"pool":args.get("--pool")?,"node":args.get("--node")?,
                "address":args.get("--address")?,"kind":"static","generation":args.take("--generation").unwrap_or("1"),"valid_until":term(args.take("--valid-until"))?.to_string()})
        }
        ["ipam", "release"] => json!({"type":"release_address","claim":args.get("--claim")?}),
        ["policy", "connectivity", "set", node] => {
            json!({"type":"set_connectivity_policy","node":node,"mapping_allow":number::<bool>(args.get("--mapping")?)?,"dht_allow":args.get("--dht")?})
        }
        _ => return Err(BAD.into()),
    };
    Ok(serde_json::from_value::<ActionDto>(action)
        .map_err(|_| BAD)?
        .into())
}

fn write_network(client: &Client, args: &mut Args<'_>, file: &str) -> Result<()> {
    let signing = SigningOptions::parse(args)?;
    args.finish()?;
    let (plan, view) = client.plan(Path::new(file))?;
    if plan.actions.is_empty() {
        return client.output(&json!({"state":"unchanged","operations":[],"summary":plan.summary}));
    }
    let mut writer = signing.open(client)?;
    if writer.head["digest"] != view["digest"] || writer.head["commit_id"] != view["head_id"] {
        return Err("STALE_VERSION".into());
    }
    if plan.actions.len() > 1 && !writer.has_root() && !writer.wait {
        return Err("Multiple changes require --wait for an external root".into());
    }
    let mut outcomes = Vec::new();
    let mut submitted = Vec::new();
    let result = (|| {
        let mut actions = plan.actions.into_iter().peekable();
        while let Some(action) = actions.next() {
            let more = actions.peek().is_some();
            let wait = writer.wait || more;
            let (id, result) = writer.submit(client, action, wait)?;
            submitted.push(id);
            if more {
                let head = client.author_head(&writer.author, &writer.proof)?;
                if head["commit_id"] != result["commit"]["commit_id"] {
                    return Err(
                        "STALE_VERSION: an intervening commit changed the plan; review and replan"
                            .into(),
                    );
                }
                writer.head = head;
            }
            outcomes.push(result);
        }
        client.output_mutation(&json!({"state":outcomes.last().and_then(|last|last["state"].as_str()),"operations":outcomes,"summary":plan.summary}))
    })();
    result.map_err(|mut error: CliError| {
        if !submitted.is_empty() {
            error.0.push_str(&format!(
                "; submitted OpIds: {}; network apply is not atomic",
                submitted.join(", ")
            ));
        }
        error
    })
}

fn run_command(client: &Client, mut args: Args<'_>) -> Result<()> {
    let words = std::mem::take(&mut args.words);
    let read = match words.as_slice() {
        ["status"] | ["node", "status"] | ["network", "status"] => Some("node.status"),
        ["config", "get"] => Some("config.get"),
        ["mgmt", "head"] => Some("management.head"),
        ["connectivity", "status"] => Some("connectivity.status"),
        ["node", "stop"] => Some("node.stop"),
        _ => None,
    };
    if let Some(method) = read {
        args.finish()?;
        let result = client.call(method, json!({}))?;
        return if method == "node.stop" {
            client.output_mutation(&result)
        } else {
            client.output(&result)
        };
    }
    let listing = match words.as_slice() {
        ["mgmt", "commits"] => Some("management.commits"),
        ["member", "list"] => Some("members.list"),
        ["acl", "list"] => Some("acl.rules"),
        ["ipam", "pools"] => Some("ipam.pools"),
        ["ipam", "claims"] => Some("ipam.claims"),
        ["ipam", "addresses"] => Some("ipam.addresses"),
        ["policy", "connectivity", "list"] => Some("management.connectivity_policies"),
        _ => None,
    };
    if let Some(method) = listing {
        args.finish()?;
        return client.output(&client.all(method)?.value());
    }
    let result = match words.as_slice() {
        ["peers"] | ["peer", "ls"] | ["ls"] | ["paths"] => {
            args.finish()?;
            return client.peers(words == ["paths"]);
        }
        ["node", "disconnect", node] => {
            check_hex::<32>(node)?;
            args.finish()?;
            let result = client.call("node.disconnect", json!({"peer":node}))?;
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
                let result = client.call("config.reload", params)?;
                return client.output_mutation(&result);
            }
            client.call("config.validate", params)?
        }
        ["config", "reload-status", id] => {
            args.finish()?;
            client.call("config.reload_status", json!({"reload_id":id}))?
        }
        ["mgmt", "op-status", id] => {
            check_hex::<32>(id)?;
            args.finish()?;
            client.call("management.op_status", json!({"op_id":id}))?
        }
        ["mgmt", "wait", id] => {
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
            if let Some(value) = args.take("--limit") {
                let limit: u8 = number(value)?;
                if !(1..=100).contains(&limit) {
                    return Err(BAD.into());
                }
                params["limit"] = json!(limit);
            }
            if let Some(cursor) = args.take("--cursor") {
                params["cursor"] = json!(cursor);
            }
            args.finish()?;
            // 只取一页：原样打印 items、view 和 next_cursor，不续页。
            client.call("audit.list", params)?
        }
        ["mgmt", "guest-grants"] => {
            let resource = args.get("--resource")?;
            check_hex::<16>(resource)?;
            let mut params = json!({"resource":resource});
            // 与 audit list 相同：可选参数只在显式给出时按原值转发，缺省不补默认值。
            if let Some(value) = args.take("--limit") {
                let limit: u8 = number(value)?;
                if !(1..=100).contains(&limit) {
                    return Err(BAD.into());
                }
                params["limit"] = json!(limit);
            }
            if let Some(cursor) = args.take("--cursor") {
                params["cursor"] = json!(cursor);
            }
            args.finish()?;
            // 只取一页：原样打印 items、view 和 next_cursor，不续页。
            client.call("guest.grant_status", params)?
        }
        ["mgmt", "guest-status"] => {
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
        ["network", "apply", file] => return write_network(client, &mut args, file),
        ["member", "add" | "remove"]
        | ["acl", "put" | "remove" | "put-packet" | "remove-packet"]
        | ["ipam", "set-pool" | "reserve" | "release"]
        | ["policy", "connectivity", "set", _] => {
            let signing = SigningOptions::parse(&mut args)?;
            let mut writer = signing.open(client)?;
            let action = governance_action(client, &mut args, &words, &writer.head)?;
            args.finish()?;
            let wait = writer.wait;
            let (_, result) = writer.submit(client, action, wait)?;
            return client.output_mutation(&result);
        }
        _ => return Err(BAD.into()),
    };
    client.output(&result)
}

pub fn run(args: &[String]) -> ExitCode {
    match Args::parse(args).and_then(|(client, args)| run_command(&client, args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(CliError(message, code)) => {
            eprintln!("{message}");
            ExitCode::from(code)
        }
    }
}
