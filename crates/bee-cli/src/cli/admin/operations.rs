//! 连通性、票据、重入、访客和观测命令。
use super::{
    BAD, Result, bad,
    client::{Client, request_key},
    governance::{self, Signed, SigningArgs},
    read_bounded,
};
use crate::cli::{endpoint::Connection, error::CliError};
use bee::{BenchMeasurementStatus, BenchRunState, BenchTarget, DhtMode, MappingConfig, TicketClaims};
use bee_control_client::MAX_REQUEST_BYTES as REQUEST_LIMIT;
use bee_core::{
    management::{self as gov, Action},
    membership::{TICKET_LEN, Ticket},
    transport::TransportKind,
};
use bee_node::management_rpc::{decode, signing_input_base64};
use clap::{
    Args, Subcommand,
    builder::{PossibleValuesParser, TypedValueParser},
};
use serde::{Deserialize, Deserializer, de};
use serde_json::{Map, Value};
use std::{
    fmt,
    net::IpAddr,
    path::{Path, PathBuf},
};

// 给管理请求帧中的元数据留出空间。
const MAX_REJOIN_BYTES: usize = (REQUEST_LIMIT - 768) / 4 * 3;

fn parse_key(value: &str) -> Result<String> {
    request_key(value).map(str::to_owned)
}

fn decimal(value: &str) -> Result<u64> {
    let n = value.parse::<u64>().map_err(|_| bad())?;
    if n.to_string() != value {
        return Err(bad());
    }
    Ok(n)
}

fn positive(value: &str) -> Result<u64> {
    decimal(value).and_then(|n| if n == 0 { Err(bad()) } else { Ok(n) })
}

fn dht_mode() -> impl TypedValueParser<Value = DhtMode> {
    PossibleValuesParser::new(["off", "lookup", "announce"]).map(|mode| match mode.as_str() {
        "off" => DhtMode::Off,
        "lookup" => DhtMode::Lookup,
        "announce" => DhtMode::Announce,
        _ => unreachable!(),
    })
}

#[derive(Subcommand)]
pub(super) enum Connectivity {
    /// 列出连通性策略
    List,
    /// 设置成员连通性策略
    Set {
        #[command(flatten)]
        options: SigningArgs,
        #[arg(long, value_name="HEX", value_parser=nonzero_bytes::<32>)]
        node_id: [u8; 32],
        #[arg(long, action=clap::ArgAction::Set, required=true, value_name="BOOL")]
        mapping: bool,
        #[arg(long, value_name="MODE", value_parser=dht_mode())]
        dht: DhtMode,
    },
    /// 调整本机端口映射，仅本次运行有效
    MappingSet {
        #[arg(long, action=clap::ArgAction::Set, required=true, value_name="BOOL")]
        enabled: bool,
        #[arg(long, required_if_eq("enabled", "true"), value_name = "IP")]
        local_addr: Option<IpAddr>,
        #[arg(long, required_if_eq("enabled", "true"), value_name = "IP")]
        gateway_addr: Option<IpAddr>,
        #[arg(long, required_if_eq("enabled", "true"), value_name="NAME", value_parser=clap::builder::NonEmptyStringValueParser::new())]
        interface: Option<String>,
        #[arg(long, value_name="N", value_parser=decimal)]
        base_generation: Option<u64>,
        /// 幂等请求键
        #[arg(long,allow_hyphen_values=true,value_parser=parse_key)]
        key: Option<String>,
    },
    /// 替换本机 DHT 模式和引导列表，仅本次运行有效
    DhtSet {
        #[arg(long, value_parser=dht_mode())]
        mode: DhtMode,
        #[arg(long, value_name="N", value_parser=decimal)]
        base_generation: Option<u64>,
        /// 幂等请求键
        #[arg(long,allow_hyphen_values=true,value_parser=parse_key)]
        key: Option<String>,
        #[arg(num_args=1..=8, value_parser=bootstrap_entry)]
        bootstrap: Vec<String>,
    },
    /// 替换当前选用的固定种子，仅本次运行有效
    SeedsReplace {
        #[arg(long, value_name="N", value_parser=decimal)]
        base_generation: u64,
        /// 幂等请求键
        #[arg(long,allow_hyphen_values=true,value_parser=parse_key)]
        key: Option<String>,
        /// 按节点 ID 升序排列，不可重复
        #[arg(value_name="NODE_ID", required=true, num_args=1..=4, value_parser=nonzero_bytes::<32>)]
        seeds: Vec<[u8; 32]>,
    },
}

impl Connectivity {
    pub(super) fn run(self, connection: Connection) -> anyhow::Result<()> {
        let (client, result) = match self {
            Self::List => {
                let client = Client::connect(connection)?;
                return client.output(&Client::listing(&client.rpc.connectivity().policies()?)?);
            }
            Self::Set {
                options,
                node_id,
                mapping,
                dht,
            } => {
                return Signed { connection, options }.execute(Action::SetConnectivityPolicy(
                    gov::SetConnectivityPolicy {
                        node: node_id,
                        mapping_allow: mapping,
                        dht_allow: dht,
                    },
                ));
            }
            Self::MappingSet {
                enabled,
                local_addr,
                gateway_addr,
                interface,
                base_generation,
                key,
            } => {
                let config = match (enabled, local_addr, gateway_addr, interface) {
                    (false, None, None, None) => MappingConfig::Disable,
                    (true, Some(local_addr), Some(gateway_addr), Some(interface)) => MappingConfig::Enable {
                        local_addr,
                        gateway_addr,
                        interface,
                    },
                    _ => return Err(CliError::bad_arguments("MAPPING_ARGUMENTS_CONFLICT").into()),
                };
                let client = Client::connect(connection)?;
                let result = client
                    .rpc
                    .connectivity()
                    .set_mapping(config, base_generation, key.as_deref())?;
                (client, result)
            }
            Self::DhtSet {
                mode,
                bootstrap,
                base_generation,
                key,
            } => {
                let client = Client::connect(connection)?;
                let result = client
                    .rpc
                    .connectivity()
                    .set_dht(mode, &bootstrap, base_generation, key.as_deref())?;
                (client, result)
            }
            Self::SeedsReplace {
                seeds,
                base_generation,
                key,
            } => {
                if seeds.windows(2).any(|row| row[0] >= row[1]) {
                    return Err(CliError::bad_arguments("SEEDS_NOT_STRICTLY_SORTED").into());
                }
                let client = Client::connect(connection)?;
                let result = client
                    .rpc
                    .connectivity()
                    .replace_seeds(&seeds, base_generation, key.as_deref())?;
                (client, result)
            }
        };
        client.output_mutation(&Client::value(&result)?)
    }
}

fn bootstrap_entry(entry: &str) -> Result<String> {
    if !dht_bootstrap(entry) {
        return Err(bad());
    }
    Ok(entry.to_owned())
}

#[derive(Args)]
pub(super) struct TicketArgs {
    #[arg(long, value_name="HEX", value_parser=nonzero_bytes::<32>)]
    authority_ref: [u8; 32],
    #[arg(long, value_name="HEX", value_parser=nonzero_bytes::<6>)]
    network: [u8; 6],
    #[arg(long, value_name="HEX", value_parser=nonzero_bytes::<32>)]
    subject: [u8; 32],
    #[arg(long, value_name="N", value_parser=positive)]
    revision: u64,
    #[arg(long, value_name="SECONDS", value_parser=decimal)]
    valid_from: u64,
    #[arg(long, value_name="SECONDS", value_parser=decimal)]
    expires: u64,
    /// 幂等请求键
    #[arg(long,allow_hyphen_values=true,value_parser=parse_key)]
    key: Option<String>,
}

impl TicketArgs {
    fn claims(&self, revoked: bool, relay: bool, data: bool) -> Result<TicketClaims> {
        if self.expires == u64::MAX || !(1..=3600).contains(&self.expires.saturating_sub(self.valid_from)) {
            return Err(CliError::bad_arguments("TICKET_VALIDITY_INVALID"));
        }
        Ok(TicketClaims {
            network: self.network,
            subject: self.subject,
            revision: self.revision,
            not_before: self.valid_from,
            expires: self.expires,
            relay,
            data,
            revoked,
        })
    }
}

#[derive(Subcommand)]
pub(super) enum Tickets {
    /// 验证二进制 TCKT 票据
    Inspect { file: PathBuf },
    /// 接纳票据和主体的 64 字节签名
    Admit {
        file: PathBuf,
        #[arg(long, value_name = "FILE")]
        subject_proof: PathBuf,
        /// 幂等请求键
        #[arg(long,allow_hyphen_values=true,value_parser=parse_key)]
        key: Option<String>,
    },
    /// 使用节点配置的签发身份签发票据
    Issue {
        #[command(flatten)]
        ticket: TicketArgs,
        #[arg(long)]
        relay: bool,
        #[arg(long)]
        data: bool,
    },
    /// 移除成员并签发撤销票据
    Revoke {
        #[command(flatten)]
        options: SigningArgs,
        #[command(flatten)]
        ticket: TicketArgs,
    },
}

impl Tickets {
    pub(super) fn run(self, connection: Connection) -> anyhow::Result<()> {
        match self {
            Self::Inspect { file } => {
                let ticket = ticket(&file)?;
                let client = Client::connect(connection)?;
                client.output(&Client::value(&client.rpc.tickets().inspect(&ticket)?)?)
            }
            Self::Admit {
                file,
                subject_proof,
                key,
            } => {
                let proof: [u8; 64] = read_bounded(&subject_proof, 64)?.try_into().map_err(|_| bad())?;
                let ticket = ticket(&file)?;
                let client = Client::connect(connection)?;
                let admission = client.rpc.tickets().admit(&ticket, &proof, key.as_deref())?;
                client.output_mutation(&Client::value(&admission)?)
            }
            Self::Issue { ticket, relay, data } => {
                let claims = ticket.claims(false, relay, data)?;
                let client = Client::connect(connection)?;
                let issued = client
                    .rpc
                    .tickets()
                    .issue(&ticket.authority_ref, &claims, ticket.key.as_deref())?;
                client.output_mutation(&Client::value(&issued)?)?;
                if issued.ticket.is_none() {
                    return Err(CliError::missing_artifact("ticket").into());
                }
                Ok(())
            }
            Self::Revoke { options, ticket } => governance::revoke_member(
                Signed { connection, options },
                ticket.authority_ref,
                ticket.claims(true, false, false)?,
                ticket.key.as_deref(),
            ),
        }
    }
}

#[derive(Subcommand)]
pub(super) enum Rejoin {
    /// 创建会话并返回签名请求
    Prepare {
        #[arg(long,value_name="HEX", value_parser=checkpoint)]
        checkpoint_id: Option<bee::CommitId>,
        /// 幂等请求键
        #[arg(long,allow_hyphen_values=true,value_parser=parse_key)]
        key: Option<String>,
    },
    /// 将 RJNB 导入原会话
    Import {
        file: PathBuf,
        #[arg(long,value_name="HEX", value_parser=rejoin_id)]
        rejoin_id: [u8; 16],
        /// 幂等请求键
        #[arg(long,allow_hyphen_values=true,value_parser=parse_key)]
        key: Option<String>,
    },
}

pub(super) fn checkpoint(value: &str) -> Result<bee::CommitId> {
    decode::<32>(value).map(bee::CommitId::from_bytes).map_err(|_| bad())
}
fn rejoin_id(value: &str) -> Result<[u8; 16]> {
    decode(value).map_err(|_| bad())
}

impl Rejoin {
    pub(super) fn run(self, connection: Connection) -> anyhow::Result<()> {
        match self {
            Self::Prepare { checkpoint_id, key } => {
                let client = Client::connect(connection)?;
                let prepared = client.rpc.rejoin().prepare(checkpoint_id, key.as_deref())?;
                client.output_mutation(&Client::value(&prepared)?)?;
                if prepared.request.is_none() {
                    return Err(CliError::missing_artifact("request").into());
                }
                Ok(())
            }
            Self::Import { file, rejoin_id, key } => {
                let package = rejoin_package(&file)?;
                let client = Client::connect(connection)?;
                let imported = client.rpc.rejoin().import(&rejoin_id, &package, key.as_deref())?;
                client.output_mutation(&Client::value(&imported)?)
            }
        }
    }
}

#[derive(Subcommand)]
pub(super) enum Requests {
    /// 按原始 JSON 参数查询结果
    Get {
        #[arg(long, value_parser=method_name)]
        method: String,
        /// 幂等请求键
        #[arg(long,allow_hyphen_values=true,value_parser=parse_key)]
        key: String,
        #[arg(long, value_name = "FILE")]
        params: PathBuf,
    },
}

fn method_name(method: &str) -> Result<String> {
    if method.len() > 64
        || !method.contains('.')
        || !method
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_'))
    {
        return Err(bad());
    }
    Ok(method.to_owned())
}

impl Requests {
    pub(super) fn run(self, connection: Connection) -> anyhow::Result<()> {
        let Self::Get { method, key, params } = self;
        let params = request_params(&params)?;
        let original = bee_control_json::request_from_json("lookup", &method, &params, None)
            .map_err(|_| bad())?
            .operation
            .ok_or_else(bad)?;
        let client = Client::connect(connection)?;
        let result = client.rpc.requests().get(original, &key)?;
        let value =
            bee_control_json::outcome_json(&bee_control_protocol::proto::response::Outcome::RequestsGet(result))
                .map_err(|_| CliError::bad_response())?;
        client.output(&value)
    }
}

#[derive(Args)]
pub(super) struct Page {
    #[arg(long, value_name="N", value_parser=clap::value_parser!(u8).range(1..=100))]
    limit: Option<u8>,
    #[arg(long, value_name = "TOKEN")]
    cursor: Option<String>,
}

fn valid_until(value: &str) -> Result<u64> {
    if value == "permanent" {
        Ok(gov::PERMANENT)
    } else {
        value.parse().map_err(|_| bad())
    }
}

#[derive(Subcommand)]
pub(super) enum Guest {
    /// 从 JSON 文件发布 GuestEpoch 或服务策略
    PolicyPut {
        #[arg(value_parser=PossibleValuesParser::new(["service","epoch"]).map(|name| if name=="service" {bee::PolicyScope::Service} else {bee::PolicyScope::GuestEpoch}))]
        scope: bee::PolicyScope,
        file: PathBuf,
        /// 幂等请求键
        #[arg(long,allow_hyphen_values=true,value_parser=parse_key)]
        key: Option<String>,
    },
    /// 列出节点级访客地址声明与本机生效状态
    Addresses {
        #[command(flatten)]
        page: Page,
        #[arg(long,value_name="HEX",value_parser=nonzero_bytes::<32>)]
        guest_public: Option<[u8; 32]>,
    },
    /// 由本机受权成员为动态访客声明分配或续期地址
    AllocateAddress {
        #[arg(long,value_name="HEX",value_parser=nonzero_bytes::<32>)]
        guest_public: [u8; 32],
        #[arg(long,value_name="ID",value_parser=nonzero_bytes::<16>)]
        pool: [u8; 16],
    },
    /// 声明节点级访客固定或动态地址
    SetAddress {
        #[command(flatten)]
        options: SigningArgs,
        #[arg(long, value_name = "ID")]
        claim: gov::AddressClaimId,
        #[arg(long, value_name = "ID")]
        pool: gov::PoolId,
        #[arg(long, value_name = "HEX")]
        realm: Option<gov::RealmId>,
        #[arg(long,value_name="HEX",value_parser=nonzero_bytes::<32>)]
        guest_public: [u8; 32],
        #[arg(long, value_name = "IP")]
        address: Option<IpAddr>,
        #[arg(long,value_name="N",default_value="1",value_parser=positive)]
        generation: u64,
        #[arg(long,value_name="SECS",default_value="permanent",value_parser=valid_until)]
        valid_until: u64,
    },
    /// 释放节点级访客地址声明
    RemoveAddress {
        #[command(flatten)]
        options: SigningArgs,
        #[arg(long, value_name = "ID")]
        claim: gov::AddressClaimId,
    },
}

impl Guest {
    pub(super) fn run(self, connection: Connection) -> anyhow::Result<()> {
        match self {
            Self::PolicyPut { scope, file, key } => {
                let policy: bee::ServicePolicyDto = serde_json::from_value(request_params(&file)?)
                    .map_err(|error| CliError::invalid_input(BAD, error))?;
                let client = Client::connect(connection)?;
                let result = client.rpc.guest().policy_put(scope, policy, key.as_deref())?;
                client.output_mutation(&Client::value(&result)?)
            }
            Self::Addresses { guest_public, page } => {
                let client = Client::connect(connection)?;
                let result = client.rpc.guest().address_status_page(
                    guest_public.as_ref(),
                    page.cursor.as_deref(),
                    page.limit,
                )?;
                client.output(&Client::value(&result)?)
            }
            Self::AllocateAddress { guest_public, pool } => {
                let client = Client::connect(connection)?;
                let prepared = client.rpc.guest().allocate_address(&guest_public, &pool)?;
                client.output(&Client::value(&prepared)?)
            }
            Self::SetAddress {
                options,
                claim,
                pool,
                realm,
                guest_public,
                address,
                generation,
                valid_until,
            } => Signed { connection, options }.execute_with(|_, head| {
                Ok(Action::SetGuestAddress(gov::SetGuestAddress {
                    claim,
                    realm: realm.or(head.realm).ok_or_else(CliError::bad_response)?,
                    pool,
                    guest_public,
                    guest_address: address,
                    generation,
                    valid_until,
                }))
            }),
            Self::RemoveAddress { options, claim } => {
                Signed { connection, options }.execute(Action::ReleaseAddress(gov::ReleaseAddress { claim }))
            }
        }
    }
}

fn bench_target(target: &str) -> Result<BenchTarget> {
    match target.parse::<IpAddr>() {
        Ok(ip) if ip.to_string() == target => Ok(BenchTarget::Address(ip)),
        Ok(_) => Err(bad()),
        Err(_) => nonzero_bytes::<32>(target).map(BenchTarget::Node),
    }
}

#[derive(Subcommand)]
pub(super) enum Bench {
    /// 按节点 ID 或 IP 开始测量
    Start {
        #[arg(value_parser=bench_target)]
        target: BenchTarget,
        #[arg(long,value_name="NAME",value_parser=PossibleValuesParser::new(TransportKind::NAMES).try_map(|name| TransportKind::from_name(&name).ok_or_else(bad)))]
        channel: Option<TransportKind>,
        /// 幂等请求键
        #[arg(long,allow_hyphen_values=true,value_parser=parse_key)]
        key: Option<String>,
    },
    /// 读取一次测量快照
    Status {
        #[arg(value_parser=nonzero_bytes::<4>)]
        run_id: [u8; 4],
    },
}

impl Bench {
    pub(super) fn run(self, connection: Connection) -> anyhow::Result<()> {
        let client = Client::connect(connection)?;
        match self {
            Self::Start { target, channel, key } => {
                let started = client.rpc.bench().start(&target, channel, key.as_deref())?;
                client.output_mutation(&Client::value(&started)?)
            }
            Self::Status { run_id } => bench_status(&client, run_id),
        }
    }
}

#[derive(Subcommand)]
pub(super) enum Observability {
    /// 读取一页已知节点
    Nodes(Page),
}

impl Observability {
    pub(super) fn run(self, connection: Connection) -> anyhow::Result<()> {
        let Self::Nodes(page) = self;
        let client = Client::connect(connection)?;
        let result = client
            .rpc
            .observability()
            .nodes_page(page.cursor.as_deref(), page.limit)?;
        client.output(&Client::value(&result)?)
    }
}

fn nonzero_bytes<const N: usize>(value: &str) -> Result<[u8; N]> {
    let bytes = decode::<N>(value).map_err(|_| bad())?;
    if bytes == [0; N] {
        return Err(bad());
    }
    Ok(bytes)
}

fn dht_bootstrap(entry: &str) -> bool {
    if let Ok(addr) = entry.parse::<std::net::SocketAddrV4>() {
        return bee_core::transport::is_unicast_target(addr.into());
    }
    entry.rsplit_once(':').is_some_and(|(host, port)| {
        !host.is_empty()
            && !host.bytes().any(|b| b.is_ascii_whitespace() || matches!(b, b':' | 0))
            && port.parse::<u16>().is_ok_and(|port| port != 0)
            && host.parse::<IpAddr>().is_err()
    })
}

fn ticket(file: &Path) -> Result<String> {
    let bytes = read_bounded(file, TICKET_LEN)?;
    Ticket::decode(&bytes).map_err(|_| bad())?;
    Ok(signing_input_base64(&bytes))
}

fn rejoin_package(file: &Path) -> Result<String> {
    let bytes = read_bounded(file, MAX_REJOIN_BYTES * 2 + 1)?;
    let text = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    if text.len() > MAX_REJOIN_BYTES * 2 || !text.len().is_multiple_of(2) || !text.starts_with(b"524a4e420001") {
        return Err(bad());
    }
    let package = bee_core::encoding::decode_vec(text).ok_or_else(bad)?;
    Ok(signing_input_base64(&package))
}

fn bench_status(client: &Client, run_id: [u8; 4]) -> anyhow::Result<()> {
    let status = client.rpc.bench().status(run_id)?;
    let incomplete = match status.state {
        BenchRunState::Running => false,
        BenchRunState::Failed => true,
        BenchRunState::Completed => {
            status.measurements.is_empty()
                || status.measurements.iter().any(|channel| {
                    channel.status != BenchMeasurementStatus::Ok
                        || channel.rtt_ms.is_none()
                        || channel.receive.is_none()
                })
        }
    };
    let result = Client::value(&status)?;
    client.output(&result)?;
    if incomplete {
        Err(CliError::BenchIncomplete.into())
    } else {
        Ok(())
    }
}

fn request_params(path: &Path) -> Result<Value> {
    let bytes = read_bounded(path, REQUEST_LIMIT)?;
    let Unique(params) = serde_json::from_slice(&bytes).map_err(|error| CliError::invalid_input(BAD, error))?;
    if !params.is_object() {
        return Err(bad());
    }
    Ok(params)
}

// Preserve the server's duplicate-key rejection: an ordinary Value would silently merge keys
// before requests.get can compare the supplied parameters to the original request.
struct Unique(Value);

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = Unique;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON values without floating-point numbers or duplicate keys")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Unique, E> {
                Ok(Unique(Value::Bool(value)))
            }
            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Unique, E> {
                Ok(Unique(value.into()))
            }
            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Unique, E> {
                Ok(Unique(value.into()))
            }
            fn visit_str<E: de::Error>(self, value: &str) -> Result<Unique, E> {
                Ok(Unique(value.into()))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Unique, A::Error> {
                let mut items = Vec::new();
                while let Some(Unique(value)) = seq.next_element()? {
                    items.push(value);
                }
                Ok(Unique(Value::Array(items)))
            }
            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Unique, A::Error> {
                let mut items = Map::new();
                while let Some((key, Unique(value))) = map.next_entry()? {
                    if items.insert(key, value).is_some() {
                        return Err(de::Error::custom("duplicate JSON key"));
                    }
                }
                Ok(Unique(Value::Object(items)))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}
