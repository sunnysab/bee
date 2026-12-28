//! 目录名称、成员资格和地址分配分别授权。
use super::{
    Client, bad,
    governance::{Signed, SigningArgs},
};
use crate::cli::{endpoint::Connection, error::CliError};
use bee_core::{
    encoding::{decode, hex},
    management::{self as g, Action},
    network_config::Cidr,
};
use clap::Subcommand;
use std::net::IpAddr;

pub(super) fn id<const N: usize>(text: &str) -> Result<[u8; N], String> {
    decode(text).ok_or_else(|| format!("需要 {} 位十六进制标识", N * 2))
}
pub(super) fn expiry(text: &str) -> Result<u64, &'static str> {
    match text {
        "never" | "permanent" => Ok(g::PERMANENT),
        _ => text.parse().ok().filter(|v| *v > 0).ok_or("须为正整数 Unix 秒或 never"),
    }
}
#[derive(Subcommand)]
pub(super) enum Dns {
    /// 分页列出 DNS 配置。
    List {
        #[arg(long)]
        cursor: Option<String>,
        #[arg(long,value_parser=clap::value_parser!(u8).range(1..=100))]
        limit: Option<u8>,
    },
    /// 设置网络域名，例如 office.bee。
    SetDomain {
        #[command(flatten)]
        options: SigningArgs,
        #[arg(long)]
        domain: String,
    },
    /// 设置节点名称。
    SetNode {
        #[command(flatten)]
        options: SigningArgs,
        #[arg(long,value_parser=id::<32>)]
        node_id: [u8; 32],
        #[arg(long)]
        name: String,
    },
    /// 设置服务名称。
    SetService {
        #[command(flatten)]
        options: SigningArgs,
        #[arg(long,value_parser=id::<16>)]
        service: [u8; 16],
        #[arg(long)]
        name: String,
    },
    /// 设置区内 CNAME 别名。
    SetAlias {
        #[command(flatten)]
        options: SigningArgs,
        #[arg(long)]
        name: String,
        #[arg(long, required_unless_present = "node_id", conflicts_with = "node_id")]
        target: Option<String>,
        #[arg(long,value_parser=id::<32>)]
        node_id: Option<[u8; 32]>,
    },
    /// 删除区内别名。
    RemoveAlias {
        #[command(flatten)]
        options: SigningArgs,
        #[arg(long)]
        name: String,
    },
    /// 删除节点名称。
    RemoveNode {
        #[command(flatten)]
        options: SigningArgs,
        #[arg(long,value_parser=id::<32>)]
        node_id: [u8; 32],
    },
    /// 删除服务名称。
    RemoveService {
        #[command(flatten)]
        options: SigningArgs,
        #[arg(long,value_parser=id::<16>)]
        service: [u8; 16],
    },
}
impl Dns {
    pub(super) fn run(self, connection: Connection) -> anyhow::Result<()> {
        let (options, action) = match self {
            Self::List { cursor, limit } => {
                use bee_control_protocol::proto::{PageRequest, response::Outcome};
                let client = Client::connect(connection)?;
                let result = client.rpc.dns_page(PageRequest {
                    cursor,
                    limit: limit.map(u32::from),
                })?;
                return client.output(
                    &bee_control_json::outcome_json(&Outcome::ManagementDns(result))
                        .map_err(|_| CliError::bad_response())?,
                );
            }
            Self::SetDomain { options, domain } => (options, Action::SetDnsDomain(domain)),
            Self::SetNode { options, node_id, name } => (
                options,
                Action::SetNodeName {
                    node: node_id,
                    name: Some(name),
                },
            ),
            Self::SetService { options, service, name } => (
                options,
                Action::SetServiceName {
                    service,
                    name: Some(name),
                },
            ),
            Self::RemoveNode { options, node_id } => (
                options,
                Action::SetNodeName {
                    node: node_id,
                    name: None,
                },
            ),
            Self::RemoveService { options, service } => (options, Action::SetServiceName { service, name: None }),
            Self::SetAlias {
                options,
                name,
                target,
                node_id,
            } => {
                if node_id == Some([0; 32]) {
                    return Err(bad().into());
                }
                let target = target.or_else(|| node_id.map(|n| hex(&n[..8])));
                (options, Action::SetDnsAlias { name, target })
            }
            Self::RemoveAlias { options, name } => (options, Action::SetDnsAlias { name, target: None }),
        };
        Signed { connection, options }.execute(action)
    }
}
#[derive(Subcommand)]
pub(super) enum Member {
    /// 列出成员。
    List,
    /// 授予成员资格。
    Add {
        #[command(flatten)]
        options: SigningArgs,
        #[arg(long,value_parser=id::<32>)]
        node_id: [u8; 32],
        #[arg(long)]
        relay: bool,
        #[arg(long)]
        data: bool,
        #[arg(long,value_parser=expiry,default_value="never")]
        expires: u64,
    },
    /// 撤销成员资格。
    Remove {
        #[command(flatten)]
        options: SigningArgs,
        #[arg(long,value_parser=id::<32>)]
        node_id: [u8; 32],
    },
}
impl Member {
    pub(super) fn run(self, connection: Connection) -> anyhow::Result<()> {
        match self {
            Self::List => {
                let client = Client::connect(connection)?;
                client.output(&Client::listing(&client.rpc.members().list()?)?)
            }
            Self::Add {
                options,
                node_id,
                relay,
                data,
                expires,
            } => Signed { connection, options }.execute(Action::AddMember(g::AddMember {
                node: node_id,
                group: None,
                relay,
                data,
                expires,
            })),
            Self::Remove { options, node_id } => {
                Signed { connection, options }.execute(Action::RemoveMember(g::RemoveMember { node: node_id }))
            }
        }
    }
}
#[derive(Clone, Copy, clap::ValueEnum)]
pub(super) enum PoolKind {
    Member,
    Guest,
}
fn generation(s: &str) -> Result<u64, &'static str> {
    s.parse::<u64>()
        .ok()
        .filter(|x| x.to_string() == s)
        .ok_or("需要无前导零的代次")
}
#[derive(Subcommand)]
pub(super) enum Ipam {
    /// 列出地址池。
    Pools,
    /// 列出地址。
    Addresses,
    /// 列出地址声明。
    Claims,
    /// 设置地址池。
    SetPool {
        #[command(flatten)]
        options: SigningArgs,
        #[arg(long)]
        pool: g::PoolId,
        #[arg(long)]
        realm: Option<g::RealmId>,
        #[arg(long)]
        cidr: Cidr,
        #[arg(long, value_enum, default_value = "member")]
        kind: PoolKind,
        #[arg(long)]
        lease_secs: u32,
    },
    /// 静态预留地址。
    Reserve {
        #[command(flatten)]
        options: SigningArgs,
        #[arg(long)]
        claim: g::AddressClaimId,
        #[arg(long)]
        pool: g::PoolId,
        #[arg(long)]
        realm: Option<g::RealmId>,
        #[arg(long,value_parser=id::<32>)]
        node_id: [u8; 32],
        #[arg(long)]
        address: IpAddr,
        #[arg(long,default_value="1",value_parser=generation)]
        generation: u64,
        #[arg(long,default_value="never",value_parser=expiry)]
        valid_until: u64,
    },
    /// 释放地址声明。
    Release {
        #[command(flatten)]
        options: SigningArgs,
        #[arg(long)]
        claim: g::AddressClaimId,
    },
}
impl Ipam {
    pub(super) fn run(self, connection: Connection) -> anyhow::Result<()> {
        match self {
            Self::SetPool {
                options,
                pool,
                realm,
                cidr,
                kind,
                lease_secs,
            } => Signed { connection, options }.execute_with(|_, head| {
                Ok(Action::SetIpPool(g::SetIpPool {
                    pool,
                    realm: realm.or(head.realm).ok_or_else(CliError::bad_response)?,
                    address: cidr.address(),
                    prefix_len: cidr.prefix_len(),
                    kind: match kind {
                        PoolKind::Member => g::PoolKind::Member,
                        PoolKind::Guest => g::PoolKind::Guest,
                    },
                    lease_secs,
                }))
            }),
            Self::Reserve {
                options,
                claim,
                pool,
                realm,
                node_id,
                address,
                generation,
                valid_until,
            } => Signed { connection, options }.execute_with(|_, head| {
                Ok(Action::ReserveAddress(g::ReserveAddress {
                    claim,
                    pool,
                    realm: realm.or(head.realm).ok_or_else(CliError::bad_response)?,
                    node: node_id,
                    address,
                    kind: g::AddressClaimKind::Static,
                    generation,
                    valid_until,
                }))
            }),
            Self::Release { options, claim } => {
                Signed { connection, options }.execute(Action::ReleaseAddress(g::ReleaseAddress { claim }))
            }
            query => {
                let client = Client::connect(connection)?;
                let ipam = client.rpc.ipam();
                let result = match query {
                    Self::Pools => Client::listing(&ipam.pools()?)?,
                    Self::Addresses => Client::listing(&ipam.addresses()?)?,
                    Self::Claims => Client::listing(&ipam.claims()?)?,
                    _ => unreachable!(),
                };
                client.output(&result)
            }
        }
    }
}
