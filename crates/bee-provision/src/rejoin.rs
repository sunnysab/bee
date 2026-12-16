//! 从受保护的本地配置启动重新入网会话或签发证明。
use bee_core::RpcFailure;
use bee_core::{
    Error, Result,
    membership::{TICKET_LEN, Ticket},
};
use bee_local_config::protected;
pub use bee_node::rejoin::{
    Context, IssueConfig, MAX_BUNDLE, Published, REQUEST_LEN, SESSION_LIMIT, Session, issue,
};
use serde::Deserialize;
use std::path::{Path, PathBuf};

const MAX_CONFIG: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Anchors {
    network: bee_core::NetworkId,
    governance_public: [u8; 32],
    epoch: u64,
    realm: [u8; 16],
    old_node: [u8; 32],
    authorities: Vec<[u8; 32]>,
}

impl TryFrom<Anchors> for Context {
    type Error = Error;
    fn try_from(a: Anchors) -> Result<Self> {
        Ok(Self {
            network: a.network,
            governance_public: a.governance_public,
            epoch: a.epoch,
            realm: a.realm.try_into()?,
            old_node: a.old_node,
            authorities: a.authorities,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BeginConfig {
    anchors: Anchors,
    target: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssuerConfig {
    anchors: Anchors,
    state_file: PathBuf,
    owner: [u8; 32],
    governance_identity_file: PathBuf,
    ticket_file: PathBuf,
    request_file: PathBuf,
}

fn bad() -> Error {
    Error::Rpc(RpcFailure::RejoinBadProof)
}

/// 创建仅在当前进程存活的申请，并返回配置指定的发布目录。
pub fn begin_from_file(config: &Path) -> Result<(Session, PathBuf)> {
    let cfg: BeginConfig =
        bee_local_config::toml_config::deserialize(&protected(config, MAX_CONFIG)?)
            .map_err(|_| bad())?;
    Ok((Session::begin(cfg.anchors.try_into()?)?, cfg.target))
}

/// 以管理员指定的当前治理存储为准，只接受公开请求和已签票据。
pub fn issue_from_file(config: &Path) -> Result<Vec<u8>> {
    let cfg: IssuerConfig =
        bee_local_config::toml_config::deserialize(&protected(config, MAX_CONFIG)?)
            .map_err(|_| bad())?;
    let request_hex = protected(&cfg.request_file, REQUEST_LEN * 2 + 1)?;
    let text = std::str::from_utf8(request_hex.strip_suffix(b"\n").unwrap_or(&request_hex))
        .map_err(|_| bad())?;
    let request = bee_core::encoding::decode::<REQUEST_LEN>(text).ok_or_else(bad)?;
    let governance = bee_local_config::identity::load(&cfg.governance_identity_file)?;
    let ticket = Ticket::decode(&protected(&cfg.ticket_file, TICKET_LEN)?)?;
    issue(
        &request,
        ticket,
        IssueConfig {
            state_file: cfg.state_file,
            owner: cfg.owner,
            context: cfg.anchors.try_into()?,
        },
        &governance,
        crate::unix_seconds()?,
    )
}
