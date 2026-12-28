//! Network-only Guest entrypoint. Guest no longer owns a TCP service backend,
//! capability journal or dedicated service control channel.
use super::network;
#[cfg(target_os = "linux")]
use crate::fs::read_protected as protected;
use bee_core::{Error, NetworkId, Result};
use bee_local_config::identity;
#[cfg(windows)]
fn protected(path: &Path, max: usize) -> Result<Vec<u8>> {
    bee_local_config::protected(path, max).map_err(|error| match error {
        bee_local_config::ConfigError::Io(error) => error.into(),
        bee_local_config::ConfigError::Invalid(_) => bad(),
    })
}
use bee_local_config::toml_config::{ConfigValue, document};
use serde::Deserialize;
use std::{
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

fn bad() -> Error {
    Error::Invalid("BAD_GUEST_NETWORK_CONFIG")
}

fn decode<const N: usize>(text: &str) -> Result<[u8; N]> {
    if text.len() != N * 2 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(bad());
    }
    let mut out = [0u8; N];
    for (index, slot) in out.iter_mut().enumerate() {
        let high = (text.as_bytes()[index * 2] as char).to_digit(16).ok_or_else(bad)?;
        let low = (text.as_bytes()[index * 2 + 1] as char).to_digit(16).ok_or_else(bad)?;
        *slot = ((high << 4) | low) as u8;
    }
    Ok(out)
}

#[derive(Deserialize)]
struct RawGuestConfig {
    identity_file: String,
    network: String,
    roots: Vec<String>,
    business_pid: Option<u64>,
    business_inode: Option<u64>,
    duration_seconds: Option<u64>,
}

struct GuestConfig {
    identity_file: String,
    network_id: NetworkId,
    roots: Vec<[u8; 32]>,
    namespace: Option<(u32, u64)>,
    duration: Option<Duration>,
    network: network::Config,
}

fn parse_config(bytes: &[u8]) -> Result<GuestConfig> {
    let document = document(bytes).map_err(|_| bad())?;
    let value = ConfigValue::from_document(&document).map_err(|_| bad())?;
    let raw: RawGuestConfig = toml_edit::de::from_document(document).map_err(|_| bad())?;
    let network = network::Config::parse(&value)?;
    let namespace = match (raw.business_pid, raw.business_inode) {
        (Some(pid), Some(inode)) => Some((u32::try_from(pid).map_err(|_| bad())?, inode)),
        (None, None) => None,
        _ => return Err(bad()),
    };
    let duration = match raw.duration_seconds {
        None => None,
        Some(0) => return Err(bad()),
        Some(seconds) => Some(Duration::from_secs(seconds)),
    };
    if raw.roots.is_empty() || raw.roots.len() > 4 {
        return Err(bad());
    }
    let roots = raw
        .roots
        .iter()
        .map(|value| decode::<32>(value))
        .collect::<Result<Vec<_>>>()?;
    let network_id = decode::<6>(&raw.network)?;
    Ok(GuestConfig {
        identity_file: raw.identity_file,
        network_id,
        roots,
        namespace,
        duration,
        network,
    })
}

async fn run_inner(path: &Path, permit_path: Option<&Path>) -> Result<()> {
    let cfg = parse_config(&protected(path, 64 * 1024)?)?;
    let identity = Arc::new(identity::load(Path::new(&cfg.identity_file))?);
    #[cfg(target_os = "linux")]
    let permit = permit_path
        .map(|path| crate::permit::load(path, cfg.network_id, identity.id()))
        .transpose()?;
    #[cfg(not(target_os = "linux"))]
    if permit_path.is_some() {
        return Err(Error::Invalid("NATIVE_LINUX_REQUIRED"));
    }
    network::run(network::RunArgs {
        identity,
        network: cfg.network_id,
        roots: cfg.roots,
        config: cfg.network,
        namespace: cfg.namespace,
        duration: cfg.duration,
        start: Instant::now(),
        #[cfg(target_os = "linux")]
        permit,
    })
    .await
}

pub fn run(path: &Path) -> Result<()> {
    crate::runtime::handle().block_on(run_async(path))
}

pub async fn run_async(path: &Path) -> Result<()> {
    let result = run_inner(path, None).await;
    let flushed = super::super::output::flush().await;
    result.and(flushed)
}

#[cfg(target_os = "linux")]
pub fn run_native(path: &Path, permit_path: &Path) -> Result<()> {
    crate::runtime::handle().block_on(run_native_async(path, permit_path))
}

#[cfg(target_os = "linux")]
pub async fn run_native_async(path: &Path, permit_path: &Path) -> Result<()> {
    let result = run_inner(path, Some(permit_path)).await;
    let flushed = super::super::output::flush().await;
    result.and(flushed)
}
