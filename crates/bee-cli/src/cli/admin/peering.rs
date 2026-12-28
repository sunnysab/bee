//! 跨网本地操作、离线签发和治理提案共用同一棵命令树。
use super::{
    bad,
    client::Client,
    peering_policy::{Policy, dht, hex, relation},
};
use crate::cli::endpoint::Connection;
use anyhow::Context;
use bee_core::peering::authorization::{MemberScope, PeeringIssuerDelegation, PeeringRelationId};
use clap::{ArgMatches, Args, Command, FromArgMatches, Subcommand, ValueEnum};
use std::{
    io::Write,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
};

#[derive(Subcommand)]
enum Operation {
    /// 离线签发成员本人使用的 PID1 委托。
    ///
    /// 参数须来自已核验的治理状态或受信任导出；不验证成员、地址归属、关系或期限是否仍有效。安装前须核对。
    SignMemberDelegation(Delegation),
    #[command(flatten)]
    Policy(Policy),
    /// 安装原始 PAC1 访问凭据。
    InstallAccessCredential(Install),
    /// 安装原始 PRV1 撤销证明。
    InstallRevocation(Install),
    /// 安装原始 PID1 签发委托。
    InstallIssuerDelegation(Install),
    /// 登记跨网关系发现入口。
    SetBootstrapEndpoint(Endpoint),
    /// 移除跨网关系固定发现入口。
    RemoveBootstrapEndpoint(Endpoint),
    /// 登记隐私中继会合服务与本网会合密钥。
    SetRendezvousEndpoint {
        #[command(flatten)]
        endpoint: Endpoint,
        /// 32 字节原始会合密钥文件。
        #[arg(long, value_name = "FILE")]
        key_file: PathBuf,
    },
    #[cfg_attr(
        target_os = "linux",
        doc = "替换关系 DHT 的完整绑定；至少指定一族，两族索引不能相同，off 也适用。"
    )]
    #[cfg_attr(
        windows,
        doc = "Windows 本机关系 DHT 仅支持 off；仍须指定至少一族，两族索引不能相同。其他节点的治理上限用 put-discovery --dht 设置。"
    )]
    SetDht(Dht),
    /// 查看跨网关系、用途、材料、路径与缺失原因。
    Status {
        #[command(flatten)]
        connection: Connection,
        /// 只显示指定关系 ID。
        #[arg(long,value_parser=relation,value_name="HEX")]
        relation: Option<PeeringRelationId>,
        /// 按目标地址投影首选路径。
        #[arg(long, value_name = "IP")]
        target: Option<IpAddr>,
    },
}
#[derive(Args)]
struct Mutation {
    #[command(flatten)]
    connection: Connection,
    /// 请求幂等键。
    #[arg(long, allow_hyphen_values = true)]
    key: Option<String>,
}
#[derive(Args)]
struct Install {
    #[command(flatten)]
    write: Mutation,
    file: PathBuf,
}
fn socket_addr(s: &str) -> super::Result<SocketAddr> {
    s.parse::<SocketAddr>()
        .ok()
        .filter(|addr| addr.port() != 0)
        .ok_or_else(bad)
}
#[derive(Args)]
#[group(id = "PeeringEndpoint")]
struct Endpoint {
    #[command(flatten)]
    write: Mutation,
    #[arg(long,value_parser=relation,value_name="HEX")]
    relation: PeeringRelationId,
    /// 本机 UDP 绑定索引。
    #[arg(long, value_name = "N")]
    bind_socket: u64,
    /// IP:port，IPv6 使用 [地址]:port。
    #[arg(long,value_parser=socket_addr,value_name="ADDR")]
    endpoint: SocketAddr,
}
#[derive(Args)]
struct Dht {
    #[command(flatten)]
    write: Mutation,
    #[arg(long,value_parser=relation,value_name="HEX")]
    relation: PeeringRelationId,
    /// 本机 IPv4 UDP 绑定索引。
    #[arg(long, required_unless_present = "ipv6_socket")]
    ipv4_socket: Option<u64>,
    /// 本机 IPv6 UDP 绑定索引。
    #[arg(long)]
    ipv6_socket: Option<u64>,
    #[arg(long, value_parser = dht)]
    #[cfg_attr(windows, arg(value_name = "off"))]
    #[cfg_attr(target_os = "linux", arg(value_name = "off|lookup|announce"))]
    mode: bee::DhtMode,
    /// 32 字节原始关系发现密钥文件。
    #[arg(long, value_name = "FILE")]
    key_file: Option<PathBuf>,
    /// 关系发现密钥代次。
    #[arg(long)]
    key_generation: Option<u64>,
    /// DHT 引导路由器 host:port，最多八个。
    #[arg(long,value_name="ADDR",value_parser=bootstrap)]
    bootstrap: Vec<String>,
}
fn bootstrap(s: &str) -> super::Result<String> {
    dht_bootstrap(s).then(|| s.to_owned()).ok_or_else(bad)
}
fn dht_bootstrap(entry: &str) -> bool {
    if let Ok(addr) = entry.parse::<std::net::SocketAddrV6>() {
        return addr.port() != 0 && addr.scope_id() == 0 && addr.ip().to_ipv4_mapped().is_none();
    }
    let Some((host, port)) = entry.split_once(':') else {
        return false;
    };
    !host.is_empty()
        && !host
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, ':' | '\0' | '[' | ']'))
        && !port.is_empty()
        && !port.contains(':')
        && port.chars().all(|c| c.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|port| port != 0)
}

#[derive(Clone, Copy, ValueEnum)]
enum Role {
    Data,
    DataRelay,
}
#[derive(Clone)]
struct Nullable<T>(Option<T>);
fn nullable<T: std::str::FromStr>(s: &str) -> super::Result<Nullable<T>> {
    if s == "none" {
        Ok(Nullable(None))
    } else {
        s.parse().map(|value| Nullable(Some(value))).map_err(|_| bad())
    }
}
#[derive(Args)]
struct Delegation {
    /// 本网络当前治理根身份文件。
    #[arg(long, value_name = "FILE")]
    root: PathBuf,
    #[arg(long,value_parser=hex::<6>,value_name="HEX")]
    network: bee_core::NetworkId,
    #[arg(long,value_parser=relation,value_name="HEX")]
    relation: PeeringRelationId,
    #[arg(long,value_parser=hex::<32>,value_name="HEX")]
    member_public: [u8; 32],
    /// 跨网关系代次。
    #[arg(long,value_parser=clap::value_parser!(u64).range(1..))]
    generation: u64,
    /// 根认证的证明版本，须高于相应已撤销水位。
    #[arg(long,value_parser=clap::value_parser!(u64).range(1..))]
    version: u64,
    #[arg(long,value_parser=nullable::<u32>,required=true,value_name="N|none")]
    group: Nullable<u32>,
    #[arg(long, value_enum)]
    role: Role,
    #[arg(long,value_parser=nullable::<Ipv4Addr>,required=true,value_name="IP|none")]
    ipv4: Nullable<Ipv4Addr>,
    #[arg(long,value_parser=nullable::<Ipv6Addr>,required=true,value_name="IP|none")]
    ipv6: Nullable<Ipv6Addr>,
    #[arg(long, value_name = "UNIX_SECONDS")]
    not_before: u64,
    #[arg(long, value_name = "UNIX_SECONDS")]
    expires: u64,
    /// 新建 PID1 公有证明文件，不覆盖已有文件。
    #[cfg_attr(windows, doc = "Windows 须指定受保护私有目录中的绝对路径。")]
    #[arg(long, value_name = "FILE")]
    output: PathBuf,
}
impl Delegation {
    fn sign(self) -> anyhow::Result<()> {
        let Self {
            network,
            relation,
            member_public: issuer,
            generation,
            version,
            not_before,
            expires,
            ..
        } = self;
        let scope = MemberScope {
            generation,
            version,
            group: self.group.0,
            relay: matches!(self.role, Role::DataRelay),
            ipv4: self.ipv4.0,
            ipv6: self.ipv6.0,
        };
        if scope.ipv4.is_none() && scope.ipv6.is_none() || not_before >= expires {
            return Err(bad().into());
        }
        let root = bee_local_config::identity::load(&self.root).context("无法加载治理根身份")?;
        let delegation =
            PeeringIssuerDelegation::sign_member(&root, network, relation, issuer, scope, not_before, expires)
                .context("无法签发成员委托")?;
        let path = self.output;
        #[cfg(windows)]
        let mut output = {
            let parent = path.parent().ok_or_else(bad)?;
            let name = path.file_name().ok_or_else(bad)?;
            bee_local_config::ProtectedDir::open(parent)
                .context("证明文件须位于受保护的私有目录中")?
                .create_file(name)
                .context("无法新建证明文件，现有文件不会被覆盖")?
        };
        #[cfg(target_os = "linux")]
        let mut output = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .context("无法新建证明文件，现有文件不会被覆盖")?;
        output
            .write_all(&delegation.encode())
            .context("证明文件写入失败，输出文件可能不完整")?;
        output.sync_all().context("证明文件同步失败，输出文件状态不确定")?;
        Ok(())
    }
}
pub(in crate::cli) fn command() -> Command {
    Operation::augment_subcommands(
        Command::new("peering")
            .about("管理跨网关系、策略与互联材料")
            .subcommand_required(true),
    )
}
pub(in crate::cli) fn run(matches: &ArgMatches) -> anyhow::Result<()> {
    use Operation::*;
    match Operation::from_arg_matches(matches)? {
        SignMemberDelegation(v) => v.sign(),
        Policy(v) => v.run(),
        InstallAccessCredential(v) => v.install(Material::Credential),
        InstallRevocation(v) => v.install(Material::Revocation),
        InstallIssuerDelegation(v) => v.install(Material::Delegation),
        SetBootstrapEndpoint(v) => v.bootstrap(false),
        RemoveBootstrapEndpoint(v) => v.bootstrap(true),
        SetRendezvousEndpoint { endpoint: v, key_file } => {
            let key = super::read_bounded(&key_file, 32)?.try_into().map_err(|_| bad())?;
            let (client, id) = v.write.connect()?;
            let result = client.rpc.peering().set_rendezvous_endpoint(
                v.relation.bytes(),
                v.bind_socket,
                v.endpoint,
                key,
                id.as_deref(),
            )?;
            client.output_mutation(&Client::value(&result)?)
        }
        SetDht(v) => {
            #[cfg(windows)]
            if v.mode != bee::DhtMode::Off {
                return Err(super::CliError::precondition("DHT_UNSUPPORTED"))
                    .context("：Windows 本机关系 DHT 仅支持 off；其他节点的治理上限用 put-discovery --dht 设置。");
            }
            if v.ipv4_socket == v.ipv6_socket
                || (v.key_generation == Some(0) && v.mode != bee::DhtMode::Off)
                || v.bootstrap.len() > 8
            {
                return Err(bad().into());
            }
            let (client, key) = v.write.connect()?;
            let result = client.rpc.peering().set_dht(
                v.relation.bytes(),
                v.ipv4_socket,
                v.ipv6_socket,
                v.mode,
                v.key_file.as_deref(),
                v.key_generation,
                &v.bootstrap,
                key.as_deref(),
            )?;
            let complete = result.durable == Some(true);
            #[cfg(windows)]
            let result = {
                let mut receipt = Client::value(&result)?;
                receipt["effective_mode"] = serde_json::json!("off");
                receipt
            };
            client.output_settings(&result, complete)
        }
        Status {
            connection,
            relation,
            target,
        } => status(connection, relation, target),
    }
}
impl Mutation {
    fn connect(self) -> super::Result<(Client, Option<String>)> {
        let mut client = Client::connect(self.connection)?;
        client.json = true;
        Ok((client, self.key))
    }
}
enum Material {
    Credential,
    Revocation,
    Delegation,
}
impl Install {
    fn install(self, kind: Material) -> anyhow::Result<()> {
        use bee_core::peering::authorization::{ISSUER_DELEGATION_BYTES, PEERING_ACCESS_CREDENTIAL_MAX_BYTES};
        let limit = match kind {
            Material::Delegation => ISSUER_DELEGATION_BYTES,
            _ => PEERING_ACCESS_CREDENTIAL_MAX_BYTES,
        };
        let bytes = super::read_bounded(&self.file, limit)?;
        let (client, key) = self.write.connect()?;
        let rpc = client.rpc.peering();
        let result = match kind {
            Material::Delegation => rpc.install_issuer_delegation(&bytes, key.as_deref())?,
            Material::Credential => rpc.install_access_credential(&bytes, key.as_deref())?,
            Material::Revocation => rpc.install_revocation(&bytes, key.as_deref())?,
        };
        client.output_mutation(&Client::value(&result)?)
    }
}
impl Endpoint {
    fn bootstrap(self, remove: bool) -> anyhow::Result<()> {
        let (client, key) = self.write.connect()?;
        let rpc = client.rpc.peering();
        let result = if remove {
            rpc.remove_bootstrap_endpoint(self.relation.bytes(), self.bind_socket, self.endpoint, key.as_deref())?
        } else {
            rpc.set_bootstrap_endpoint(self.relation.bytes(), self.bind_socket, self.endpoint, key.as_deref())?
        };
        client.output_settings(&result, result.durable == Some(true))
    }
}
fn status(connection: Connection, relation: Option<PeeringRelationId>, target: Option<IpAddr>) -> anyhow::Result<()> {
    let json = connection.json;
    let status = connection.connect()?.status_at(target)?;
    let configured = status.peering.as_ref().is_some_and(|p| p.configured);
    let mut relations = status.peering.map(|p| p.relations).unwrap_or_default();
    if let Some(id) = relation {
        let hex = bee_core::encoding::hex(&id.bytes());
        relations.retain(|entry| entry.relation == hex);
    }
    if json {
        crate::cli::output::write(
            &serde_json::json!({"configured":configured,"relations":relations}),
            true,
        )?;
        return Ok(());
    }
    let mut out = std::io::stdout().lock();
    if relations.is_empty() {
        writeln!(out, "跨网关系  无")?;
    }
    for r in relations {
        writeln!(
            out,
            "跨网关系  {} 活跃={} 已选路径={} 已转发={}帧/{} 目标交付={}",
            r.relation,
            if r.active { "是" } else { "否" },
            if r.selected_path { "是" } else { "否" },
            r.forwarded_frames,
            r.forwarded_bytes,
            r.target_delivered.map_or_else(|| "未知".to_owned(), |v| v.to_string())
        )?;
        writeln!(
            out,
            "  用途  发现={} 访问={} 中继={} 资源={}",
            r.discovery.state, r.access.state, r.relay.state, r.resources.state
        )?;
        writeln!(
            out,
            "  材料  本网成员凭据={} 对端访问凭据={} 目录={} 远端成员={} 候选={}",
            if r.local_member_credential { "有" } else { "无" },
            r.peer_access_credentials,
            if r.has_directory { "有" } else { "无" },
            r.remote_members,
            r.peer_candidates
        )?;
        crate::inspect::show_relation_dht(&r.dht, "  ", &mut out)?;
        writeln!(
            out,
            "  路径  关系会话={} 隐私会话={} 转发路由={} 就绪路径={} 活跃流={}",
            r.relation_sessions, r.privacy_member_sessions, r.forward_routes, r.ready_paths, r.active_flows
        )?;
        if !r.missing.is_empty() {
            writeln!(out, "  缺失  {}", r.missing.join(","))?;
        }
    }
    Ok(())
}
