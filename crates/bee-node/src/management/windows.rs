//! Windows 治理快照及 IPAM 状态的持久化初始化。
#[path = "ipam_store.rs"]
mod ipam_store;
#[path = "mode.rs"]
#[allow(dead_code)]
pub(crate) mod mode;
#[path = "store.rs"]
pub mod store;

use bee_core::{Error, NetworkId, NodeId, Result, ipam, management::State};
use std::path::PathBuf;

#[derive(Clone)]
pub struct Config {
    pub state_file: PathBuf,
    pub governance_public: [u8; 32],
    pub epoch: u64,
    pub realm: bee_core::management::RealmId,
    pub initialize: bool,
}

/// 将验证过的治理快照及初始 IPAM 状态写入尚未发布的成员目录。
pub fn initialize_from_snapshot(
    config: &Config,
    network: NetworkId,
    owner: NodeId,
    snapshot: &[u8],
) -> Result<()> {
    if !config.initialize {
        return Err(Error::Invalid("REJOIN_CONTEXT_MISMATCH"));
    }
    let mut state = State::new(network, config.governance_public, config.epoch)?;
    state.install_snapshot(snapshot)?;
    if state.is_unavailable() {
        return Err(Error::Invalid("REJOIN_CONTEXT_MISMATCH"));
    }
    let mut store = store::Store::open(
        &config.state_file,
        network,
        owner,
        config.governance_public,
        config.epoch,
        true,
    )?;
    store.commit(state)?;
    let seed = ipam::State::new(network, owner, config.realm)?;
    let mut path = config.state_file.as_os_str().to_owned();
    path.push(".ipam");
    let addresses = ipam_store::Store::open(
        std::path::Path::new(&path),
        ipam_store::Context {
            network,
            owner,
            root: config.governance_public,
            epoch: config.epoch,
            realm: config.realm,
        },
        true,
        &seed.encode_store()?,
    )?;
    addresses.ensure_healthy()
}
