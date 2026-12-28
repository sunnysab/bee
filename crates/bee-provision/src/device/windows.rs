//! Windows 成员包的受保护文件读取。
pub(crate) use super::address::*;
use bee_core::{
    Error, Result, RpcFailure,
    membership::{TICKET_LEN, Ticket},
};
use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) const MAX_MEMBER_CONFIG: usize = 64 * 1024;

pub(crate) fn decode(value: &str) -> Option<[u8; 32]> {
    bee_core::encoding::decode(value)
}

pub fn wall() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Rpc(RpcFailure::ProvisionClock))?
        .as_secs())
}

pub(crate) fn checked_directory(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(Error::Rpc(RpcFailure::BadOnboardingPath));
    }
    bee_local_config::ProtectedDir::open(path).map_err(|_| Error::Rpc(RpcFailure::UnsafeStateDirectory))?;
    Ok(path.to_path_buf())
}

pub(crate) fn protected(path: &Path, max: usize, failure: RpcFailure) -> Result<Vec<u8>> {
    bee_local_config::protected(path, max).map_err(|error| match error {
        bee_local_config::ConfigError::Io(error) => Error::Io(error),
        bee_local_config::ConfigError::Invalid(_) => Error::Rpc(failure),
    })
}

pub(crate) fn ticket_file(path: &Path) -> Result<Ticket> {
    let bytes = protected(path, TICKET_LEN, RpcFailure::UnsafeTicketFile)?;
    if bytes.len() != TICKET_LEN {
        return Err(Error::Rpc(RpcFailure::BadTicketLength));
    }
    Ticket::decode(&bytes)
}
