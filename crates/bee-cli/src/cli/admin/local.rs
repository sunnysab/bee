//! 本地节点与配置操作：读取补丁、校验参数后才建立控制连接。
use super::{Client, bad, read_bounded};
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
