//! Immutable owned binding: a previously managed identity must not silently boot unmanaged.
use super::Config;
use bee_core::{Error, NetworkId, NodeId, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
const MAX: usize = 8192;
const DOMAIN: &[u8] = b"mesh-management-binding-v2\0";
#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Binding {
    network: NetworkId,
    owner: NodeId,
    root: [u8; 32],
    epoch: u64,
    realm: [u8; 16],
    state_file: PathBuf,
}
fn bad() -> Error {
    Error::Invalid("MANAGEMENT_BINDING_INVALID")
}
fn hash(bytes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(DOMAIN);
    hash.update(bytes);
    hash.finalize().into()
}
fn read(path: &Path) -> Result<Option<Binding>> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let metadata = file.metadata()?;
    // SAFETY: geteuid has no arguments or memory access.
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.len() > MAX as u64
    {
        return Err(bad());
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() < 40 || bytes.len() > MAX {
        return Err(bad());
    }
    if !bytes.starts_with(b"BIND") {
        return Err(Error::Invalid("MANAGEMENT_BINDING_FORMAT_INCOMPATIBLE"));
    }
    let length = u32::from_be_bytes(bytes[4..8].try_into().expect("checked length")) as usize;
    if length != bytes.len() - 40 || hash(&bytes[..bytes.len() - 32]) != bytes[bytes.len() - 32..] {
        return Err(bad());
    }
    let binding: Binding = serde_json::from_slice(&bytes[8..8 + length]).map_err(|_| bad())?;
    if binding.root == [0; 32]
        || binding.epoch == 0
        || binding.realm == [0; 16]
        || !binding.state_file.is_absolute()
    {
        return Err(bad());
    }
    Ok(Some(binding))
}
pub(crate) fn load(path: &Path, network: NetworkId, owner: NodeId) -> Result<Option<Config>> {
    let Some(binding) = read(path)? else {
        return Ok(None);
    };
    if binding.network != network || binding.owner != owner {
        return Err(bad());
    }
    Ok(Some(Config {
        state_file: binding.state_file,
        governance_public: binding.root,
        epoch: binding.epoch,
        realm: binding.realm,
        initialize: false,
    }))
}
pub(crate) fn check_config(config: &Config, stored: Option<&Config>) -> Result<()> {
    let Some(stored) = stored else {
        return if config.initialize {
            Ok(())
        } else {
            Err(Error::Invalid("MANAGEMENT_BINDING_REQUIRED"))
        };
    };
    if config.governance_public != stored.governance_public
        || config.epoch != stored.epoch
        || config.realm != stored.realm
    {
        return Err(Error::Invalid("MANAGEMENT_BINDING_CONFLICT"));
    }
    let state_file = match std::fs::canonicalize(&config.state_file) {
        Ok(path) => path,
        // Preserve the SDK state loader's missing-state error, not a relocated existing path.
        Err(error)
            if !config.initialize
                && config.state_file == stored.state_file
                && error.kind() == std::io::ErrorKind::NotFound =>
        {
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    if state_file != stored.state_file {
        return Err(Error::Invalid("MANAGEMENT_BINDING_CONFLICT"));
    }
    Ok(())
}

pub(crate) fn save(path: &Path, config: &Config, network: NetworkId, owner: NodeId) -> Result<()> {
    let previous = read(path)?;
    if previous.is_none() && !config.initialize {
        return Err(Error::Invalid("MANAGEMENT_BINDING_REQUIRED"));
    }
    let binding = Binding {
        network,
        owner,
        root: config.governance_public,
        epoch: config.epoch,
        realm: config.realm,
        state_file: std::fs::canonicalize(&config.state_file)?,
    };
    if let Some(previous) = previous {
        return if previous == binding {
            Ok(())
        } else {
            Err(Error::Invalid("MANAGEMENT_BINDING_CONFLICT"))
        };
    }
    let json = serde_json::to_vec(&binding).map_err(|_| bad())?;
    if json.len() > MAX - 40 {
        return Err(bad());
    }
    let mut bytes = b"BIND".to_vec();
    bytes.extend((json.len() as u32).to_be_bytes());
    bytes.extend(json);
    bytes.extend(hash(&bytes));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    File::open(
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?
    .sync_all()?;
    Ok(())
}
