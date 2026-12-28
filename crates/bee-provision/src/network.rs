pub(crate) mod member;
use crate::device::remove_and_sync;
use bee_core::network_config::{NetworkConfig, plan_network_changes};
use bee_core::{
    DecodeError, Error, Result, RpcFailure, UncertainOperation,
    encoding::hex,
    identity::network_id,
    ipam::{Cidr, random_ula48, validate_pool},
    management::{Effect, Op, OperationClaims, PERMANENT, PoolId, PoolKind, SetIpPool, State},
};
use bee_local_config::network_config::{export_network_toml, parse};
use std::{
    collections::BTreeMap,
    ffi::CString,
    fs::{self, DirBuilder, File, OpenOptions},
    io::Write,
    net::IpAddr,
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Component, Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Debug, thiserror::Error)]
pub enum CreateError {
    #[error("{0}")]
    Core(#[from] Error),
    #[error("NETWORK_CIDR_INVALID: {value}: {reason}")]
    Cidr { value: String, reason: String },
}

impl From<std::io::Error> for CreateError {
    fn from(error: std::io::Error) -> Self {
        Self::Core(error.into())
    }
}

fn nonzero() -> Result<[u8; 16]> {
    loop {
        let id = bee_core::random()?;
        if id != [0; 16] {
            return Ok(id);
        }
    }
}

fn parse_cidr(value: &str) -> std::result::Result<Cidr, CreateError> {
    let invalid = |reason: &str| CreateError::Cidr {
        value: value.to_owned(),
        reason: reason.to_owned(),
    };
    let (address, prefix) = value.split_once('/').ok_or_else(|| invalid("expected IP/prefix"))?;
    let address: IpAddr = address.parse().map_err(|_| invalid("invalid IP address"))?;
    let prefix: u8 = prefix.parse().map_err(|_| invalid("invalid prefix length"))?;
    let cidr =
        Cidr::new(address, prefix).map_err(|_| invalid("prefix length is out of range or host bits are not zero"))?;
    if matches!(address, IpAddr::V4(v4) if v4.is_unspecified() && prefix == 0) {
        return Err(invalid("IPv4 default route 0.0.0.0/0 is not a pool"));
    }
    if address.is_ipv4() {
        for (base, prefix, reason) in [
            ("127.0.0.0", 8, "pool must not overlap loopback addresses"),
            ("169.254.0.0", 16, "pool must not overlap link-local addresses"),
            ("224.0.0.0", 4, "pool must not overlap multicast addresses"),
        ] {
            let reserved = Cidr::new(base.parse().expect("fixed IP address"), prefix).expect("fixed CIDR");
            if cidr.overlaps(&reserved) {
                return Err(invalid(reason));
            }
        }
    }
    validate_pool(address, prefix).map_err(|error| {
        let explanation = match error {
            Error::Decode(DecodeError::InvalidValue {
                field: "address pool prefix",
                ..
            }) => "IPv6 prefix must be /48 or longer",
            Error::Decode(DecodeError::InvalidValue { field: "IPv6 pool", .. }) => {
                "IPv6 pool must be an RFC 4193 ULA in fd00::/8"
            }
            Error::Decode(DecodeError::InvalidValue {
                field: "IPAM address", ..
            }) => match address {
                IpAddr::V4(_) => {
                    "IPv4 pool address must not be unspecified, broadcast, multicast, loopback or link-local"
                }
                IpAddr::V6(_) => "IPv6 pool must be an RFC 4193 ULA in fd00::/8",
            },
            Error::Rpc(RpcFailure::VipConflict) => "pool must not overlap the reserved VIP range",
            _ => "pool violates the governance address constraints",
        };
        invalid(explanation)
    })?;
    Ok(cidr)
}

struct Temporary(PathBuf);
impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// Details of a newly created network.
pub struct NetworkCreated {
    pub directory: PathBuf,
    pub network_id: bee_core::NetworkId,
    pub authority_public: [u8; 32],
    pub cidrs: Vec<String>,
}

/// Creates an offline network in a new directory.
pub fn create_network(
    name: &str,
    cidrs: &[&str],
    node_default: Effect,
    dns_domain: Option<&str>,
    output: &Path,
) -> std::result::Result<NetworkCreated, CreateError> {
    create_network_inner(name, cidrs, node_default, dns_domain, output, None)
}

/// Creates an offline network in a new directory using an existing root identity.
pub fn create_network_with_authority(
    name: &str,
    cidrs: &[&str],
    node_default: Effect,
    dns_domain: Option<&str>,
    output: &Path,
    authority_path: &Path,
) -> std::result::Result<NetworkCreated, CreateError> {
    create_network_inner(name, cidrs, node_default, dns_domain, output, Some(authority_path))
}

fn create_network_inner(
    name: &str,
    cidrs: &[&str],
    node_default: Effect,
    dns_domain: Option<&str>,
    output: &Path,
    existing_authority: Option<&Path>,
) -> std::result::Result<NetworkCreated, CreateError> {
    if name.is_empty()
        || name.len() > 64
        || name.starts_with('-')
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(Error::Rpc(RpcFailure::NetworkNameInvalid).into());
    }
    let values = if cidrs.is_empty() {
        loop {
            let (address, prefix) = random_ula48()?;
            if validate_pool(address.into(), prefix).is_ok() {
                break vec![format!("{address}/{prefix}")];
            }
        }
    } else {
        cidrs.iter().map(|value| (*value).to_owned()).collect()
    };
    let mut parsed = values
        .iter()
        .map(|value| parse_cidr(value))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    parsed.sort_unstable_by_key(Cidr::address);
    if let Some(pair) = parsed.windows(2).find(|pair| pair[0].overlaps(&pair[1])) {
        return Err(CreateError::Cidr {
            value: format!("{}/{}", pair[1].address(), pair[1].prefix_len()),
            reason: "pools in the same realm must not overlap".into(),
        });
    }
    if !output.is_absolute() || !matches!(output.components().next_back(), Some(Component::Normal(_))) {
        return Err(Error::Rpc(RpcFailure::NetworkCreatePathInvalid).into());
    }
    let parent = output
        .parent()
        .ok_or(Error::Rpc(RpcFailure::NetworkCreatePathInvalid))?;
    match fs::symlink_metadata(output) {
        Ok(_) => return Err(Error::Rpc(RpcFailure::NetworkCreatePathExists).into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let temporary = parent.join(format!(
        ".bee-network-{}-{}",
        std::process::id(),
        hex(&bee_core::random::<16>()?)
    ));
    DirBuilder::new().mode(0o700).create(&temporary)?;
    let temporary = Temporary(temporary);
    fs::set_permissions(&temporary.0, fs::Permissions::from_mode(0o700))?;
    let authority_path = temporary.0.join("authority.identity");
    let authority = if let Some(source) = existing_authority {
        let identity = bee_local_config::identity::load(source)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&authority_path)?;
        identity.write_private(&mut file)?;
        identity
    } else {
        bee_local_config::identity::create(&authority_path)?
    };
    fs::set_permissions(&authority_path, fs::Permissions::from_mode(0o600))?;
    File::open(&authority_path)?.sync_all()?;
    let network = network_id(&authority.public());
    let realm = bee_core::management::RealmId::try_from(nonzero()?)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Rpc(RpcFailure::ProvisionClock))?
        .as_secs();
    let mut ip_pools = BTreeMap::new();
    for cidr in &parsed {
        let pool = loop {
            let pool = PoolId::try_from(nonzero()?)?;
            if !ip_pools.contains_key(&pool) {
                break pool;
            }
        };
        ip_pools.insert(
            pool,
            SetIpPool {
                pool,
                realm,
                address: cidr.address(),
                prefix_len: cidr.prefix_len(),
                kind: PoolKind::Member,
                lease_secs: 3600,
            },
        );
    }
    let desired = NetworkConfig {
        policies: Default::default(),
        clear: Default::default(),
        network,
        epoch: 1,
        realm: Some(realm),
        name: Some(name.to_owned()),
        description: None,
        node_default: Some(node_default),
        dns_domain: dns_domain.map(str::to_owned),
        node_names: BTreeMap::new(),
        service_names: BTreeMap::new(),
        dns_aliases: BTreeMap::new(),
        members: BTreeMap::new(),
        acl: BTreeMap::new(),
        packet_acl: Vec::new(),
        ip_pools,
        ip_reservations: BTreeMap::new(),
        guest_addresses: BTreeMap::new(),
        guest_policies: BTreeMap::new(),
        connectivity_policies: BTreeMap::new(),
    };
    let mut state = State::new(network, authority.public(), 1)?;
    let plan = plan_network_changes(&desired, &state)?;
    for action in plan.actions {
        let op = Op::signed(
            &authority,
            OperationClaims {
                network,
                epoch: 1,
                author_seq: state.next_root_sequence()?,
                issued: now,
                expires: PERMANENT,
                capability_proof: bee_core::management::OpId::NONE,
                parents: Vec::new(),
            },
            action,
        )?;
        let commit = state.prepare(op, &authority, now)?;
        state.accept(commit)?;
    }
    let config = export_config(&state, &desired)?;
    let snapshot = state.compact(&authority)?;
    write_file(&temporary.0.join("network.toml"), &config)?;
    write_file(&temporary.0.join("genesis.snap"), &snapshot)?;
    File::open(&temporary.0)?.sync_all()?;
    let from = CString::new(temporary.0.as_os_str().as_bytes())
        .map_err(|_| Error::Rpc(RpcFailure::NetworkCreatePathInvalid))?;
    let to =
        CString::new(output.as_os_str().as_bytes()).map_err(|_| Error::Rpc(RpcFailure::NetworkCreatePathInvalid))?;
    if let Err(error) = bee_platform::fs::rename_noreplace(libc::AT_FDCWD, &from, libc::AT_FDCWD, &to) {
        return if error.kind() == std::io::ErrorKind::AlreadyExists {
            Err(Error::Rpc(RpcFailure::NetworkCreatePathExists).into())
        } else {
            Err(error.into())
        };
    }
    if let Err(error) = File::open(parent).and_then(|dir| dir.sync_all()) {
        return match remove_and_sync(&[], &[output]) {
            Ok(()) => Err(error.into()),
            Err(cleanup) => Err(UncertainOperation::ProvisionPublish
                .caused_by_path_with_cleanup(output, error, cleanup)
                .into()),
        };
    }
    Ok(NetworkCreated {
        directory: output.to_path_buf(),
        network_id: network,
        authority_public: authority.public(),
        cidrs: values,
    })
}

/// 网络名称和描述属于离线签发目录；授权策略来自签名治理状态。
fn export_config(state: &State, config: &NetworkConfig) -> Result<Vec<u8>> {
    let exported = export_network_toml(state, config.network, config.epoch, config.realm)?;
    let mut doc = exported
        .parse::<toml_edit::DocumentMut>()
        .map_err(|_| Error::Rpc(RpcFailure::BadNetworkConfigToml))?;
    if let Some(name) = &config.name {
        doc["name"] = toml_edit::value(name.as_str());
    }
    if let Some(description) = &config.description {
        doc["description"] = toml_edit::value(description.as_str());
    }
    let bytes = doc.to_string().into_bytes();
    parse(&bytes)?;
    Ok(bytes)
}
