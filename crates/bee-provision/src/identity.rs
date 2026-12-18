//! 管理设备身份文件，只向调用方返回公开信息。
use bee_core::{
    Error, NetworkId, NodeId, Result, RpcFailure,
    identity::{Identity, network_id},
};
use std::path::Path;

pub struct PublicIdentity {
    pub public: [u8; 32],
    pub node_id: NodeId,
    /// 仅当此身份作为建网根时才是实际的网络 ID。
    pub network_if_authority: NetworkId,
}

impl From<Identity> for PublicIdentity {
    fn from(identity: Identity) -> Self {
        let public = identity.public();
        Self {
            public,
            node_id: identity.id(),
            network_if_authority: network_id(&public),
        }
    }
}

fn check_path(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(Error::Rpc(RpcFailure::UnsafeIdentityFile));
    }
    Ok(())
}

/// 创建新身份，不覆盖已有文件。Windows 会按需创建受保护的父目录。
pub fn create(path: &Path) -> Result<PublicIdentity> {
    check_path(path)?;
    #[cfg(windows)]
    let _directory = {
        use bee_local_config::ProtectedDir;
        let parent = path
            .parent()
            .ok_or(Error::Rpc(RpcFailure::UnsafeIdentityFile))?;
        match ProtectedDir::open(parent) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                ProtectedDir::create(parent)?
            }
            result => result?,
        }
    };
    bee_local_config::identity::create(path).map(Into::into)
}

/// 读取既有身份，缺失或损坏时返回错误。
pub fn inspect(path: &Path) -> Result<PublicIdentity> {
    check_path(path)?;
    bee_local_config::identity::load(path).map(Into::into)
}
