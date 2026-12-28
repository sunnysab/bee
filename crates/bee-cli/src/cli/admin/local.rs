//! 本地节点与配置操作：读取补丁、校验参数后才建立控制连接。
use super::{Client, bad, directory::id, read_bounded};
use crate::cli::endpoint::Connection;
use clap::Subcommand;
use std::path::PathBuf;

fn peer(text: &str) -> Result<bee_core::NodeId, &'static str> {
    bee_core::encoding::decode(text).ok_or("节点 ID 需要 64 个十六进制字符")
}
#[derive(Subcommand)]
pub(super) enum Node {
    /// 列出邻居。
    Peers,
    /// 列出活动路径。
    Paths,
    /// 断开与指定节点的连接。
    Disconnect {
        #[arg(value_parser=peer)]
        node: bee_core::NodeId,
    },
    /// 通过管理 RPC 停止节点。
    Stop,
}
impl Node {
    pub(super) fn run(self, connection: Connection) -> anyhow::Result<()> {
        let client = Client::connect(connection)?;
        match self {
            Self::Peers => client.peers(false),
            Self::Paths => client.peers(true),
            Self::Disconnect { node } => client.output_mutation(&Client::value(&client.rpc.node().disconnect(&node)?)?),
            Self::Stop => client.output_mutation(&Client::value(&client.rpc.node().stop()?)?),
        }
    }
}
#[derive(Subcommand)]
pub(super) enum Proxy {
    /// 按已有服务定义启动本机代理。
    Start {
        #[arg(long, value_parser = id::<16>)]
        service: [u8; 16],
        /// 使用 IPv6 监听，默认使用 IPv4。
        #[arg(long)]
        ipv6: bool,
    },
    /// 停止本机代理。
    Stop(ServiceId),
    /// 查看本机代理运行状态。
    Status(ServiceId),
}

#[derive(clap::Args)]
pub(super) struct ServiceId {
    #[arg(long, value_parser = id::<16>)]
    service: [u8; 16],
}

impl Proxy {
    pub(super) fn run(self, connection: Connection) -> anyhow::Result<()> {
        let client = Client::connect(connection)?;
        let proxy = client.rpc.proxy();
        match self {
            Self::Start { service, ipv6 } => client.output_mutation(&Client::value(&proxy.start(&service, ipv6)?)?),
            Self::Stop(args) => client.output_mutation(&Client::value(&proxy.stop(&args.service)?)?),
            Self::Status(args) => client.output(&Client::value(&proxy.status(&args.service)?)?),
        }
    }
}

#[derive(Subcommand)]
pub(super) enum Exposure {
    /// 按已有租约启动监听。
    Start(ExposureId),
    /// 停止本机监听。
    Stop(ExposureId),
    /// 查看租约对应的运行和监听状态。
    Status(ExposureId),
}

#[derive(clap::Args)]
pub(super) struct ExposureId {
    #[arg(long, value_parser = id::<16>)]
    exposure: [u8; 16],
}

impl Exposure {
    pub(super) fn run(self, connection: Connection) -> anyhow::Result<()> {
        let client = Client::connect(connection)?;
        let exposure = client.rpc.exposure();
        match self {
            Self::Start(args) => client.output_mutation(&Client::value(&exposure.start(&args.exposure)?)?),
            Self::Stop(args) => client.output_mutation(&Client::value(&exposure.stop(&args.exposure)?)?),
            Self::Status(args) => client.output(&Client::value(&exposure.status(&args.exposure)?)?),
        }
    }
}

#[derive(clap::Args)]
pub(super) struct Patch {
    /// 并发条件，默认使用当前运行配置代次。
    #[arg(long)]
    base_generation: Option<u64>,
    patch: PathBuf,
}
impl Patch {
    fn apply(self, connection: Connection, save: Option<bool>) -> anyhow::Result<()> {
        let patch = bee::ConfigPatch::from_toml(&read_bounded(&self.patch, 64 * 1024)?).map_err(|_| bad())?;
        let client = Client::connect(connection)?;
        let config = client.rpc.config();
        let generation = match self.base_generation {
            Some(g) => g,
            None => config.get()?.generation,
        };
        if let Some(durable) = save {
            let result = config.reload(generation, patch, durable)?;
            client.output_settings(&result, !durable || result.durable)
        } else {
            client.output(&Client::value(&config.validate(generation, patch)?)?)
        }
    }
}
#[derive(Subcommand)]
pub(super) enum Config {
    /// 查看当前配置。
    Get,
    /// 校验 TOML 配置补丁，不应用。
    Validate(Patch),
    /// 应用 TOML 配置补丁，默认仅本次运行有效。
    Reload {
        #[command(flatten)]
        patch: Patch,
        /// 同时保存配置，未确认保存时返回 5。
        #[arg(long)]
        durable: bool,
    },
    /// 查看重载结果。
    ReloadStatus { id: String },
}
impl Config {
    pub(super) fn run(self, connection: Connection) -> anyhow::Result<()> {
        match self {
            Self::Validate(patch) => patch.apply(connection, None),
            Self::Reload { patch, durable } => patch.apply(connection, Some(durable)),
            Self::Get => {
                let client = Client::connect(connection)?;
                client.output(&Client::value(&client.rpc.config().get()?)?)
            }
            Self::ReloadStatus { id } => {
                let client = Client::connect(connection)?;
                client.output(&Client::value(&client.rpc.config().reload_status(&id)?)?)
            }
        }
    }
}
fn sequence(text: &str) -> Result<u64, &'static str> {
    text.parse::<u64>()
        .ok()
        .filter(|seq| seq.to_string() == text)
        .ok_or("需要无前导零的十进制序号")
}
#[derive(Subcommand)]
pub(super) enum Audit {
    /// 读取一页审计事件，需要全网 DELEGATE_ADMIN 权限。
    List {
        #[arg(long,value_parser=sequence)]
        after_seq: Option<u64>,
        #[arg(long)]
        cursor: Option<String>,
        #[arg(long,value_parser=clap::value_parser!(u8).range(1..=100))]
        limit: Option<u8>,
    },
}
impl Audit {
    pub(super) fn run(self, connection: Connection) -> anyhow::Result<()> {
        let Self::List {
            after_seq,
            cursor,
            limit,
        } = self;
        let client = Client::connect(connection)?;
        client.output(&Client::value(&client.rpc.audit().page(
            after_seq,
            cursor.as_deref(),
            limit,
        )?)?)
    }
}
