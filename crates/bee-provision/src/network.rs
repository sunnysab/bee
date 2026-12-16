pub(crate) mod member;
use bee_core::{
    Error, Result, UncertainOperation,
    identity::network_id,
    ipam::{Cidr, random_ula48, validate_pool},
    management::{Op, OperationClaims, PERMANENT, PoolId, PoolKind, SetIpPool, State},
};
use bee_node::network_config::{NetworkConfig, export_network_toml, plan_network_changes};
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

#[derive(Debug)]
pub enum CreateError {
    Core(Error),
    Cidr { value: String, reason: String },
}

impl std::fmt::Display for CreateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Core(error) => write!(f, "{error}"),
            Self::Cidr { value, reason } => write!(f, "NETWORK_CIDR_INVALID: {value}: {reason}"),
        }
    }
}

impl From<Error> for CreateError {
    fn from(error: Error) -> Self {
        Self::Core(error)
    }
}

impl From<std::io::Error> for CreateError {
    fn from(error: std::io::Error) -> Self {
        Self::Core(error.into())
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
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
    let (address, prefix) = value
        .split_once('/')
        .ok_or_else(|| invalid("expected IP/prefix"))?;
    let address: IpAddr = address.parse().map_err(|_| invalid("invalid IP address"))?;
    let prefix: u8 = prefix
        .parse()
        .map_err(|_| invalid("invalid prefix length"))?;
    let cidr = Cidr::new(address, prefix)
        .map_err(|_| invalid("prefix length is out of range or host bits are not zero"))?;
    if matches!(address, IpAddr::V4(v4) if v4.is_unspecified() && prefix == 0) {
        return Err(invalid("IPv4 default route 0.0.0.0/0 is not a pool"));
    }
    if address.is_ipv4() {
        for (base, prefix, reason) in [
            ("127.0.0.0", 8, "pool must not overlap loopback addresses"),
            (
                "169.254.0.0",
                16,
                "pool must not overlap link-local addresses",
            ),
            ("224.0.0.0", 4, "pool must not overlap multicast addresses"),
        ] {
            let reserved =
                Cidr::new(base.parse().expect("fixed IP address"), prefix).expect("fixed CIDR");
            if cidr.overlaps(&reserved) {
                return Err(invalid(reason));
            }
        }
    }
    validate_pool(address, prefix).map_err(|error| {
        let explanation = match error {
            Error::Invalid("MANAGEMENT_BAD_PREFIX") => "IPv6 prefix must be /48 or longer",
            Error::Invalid("MANAGEMENT_BAD_ADDRESS" | "MANAGEMENT_NOT_ULA") => match address {
                IpAddr::V4(_) => "IPv4 pool address must not be unspecified, broadcast, multicast, loopback or link-local",
                IpAddr::V6(_) => "IPv6 pool must be an RFC 4193 ULA in fd00::/8",
            },
            Error::Invalid("MANAGEMENT_VIP_OVERLAP") => "pool must not overlap the reserved VIP range",
            _ => "pool violates the governance address constraints",
        };
        invalid(&format!("{explanation} ({error})"))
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
    default_group: Option<std::num::NonZeroU32>,
    output: &Path,
) -> std::result::Result<NetworkCreated, CreateError> {
    if name.is_empty()
        || name.len() > 64
        || name.starts_with('-')
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(Error::Invalid("NETWORK_NAME_INVALID").into());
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
    if !output.is_absolute()
        || !matches!(output.components().next_back(), Some(Component::Normal(_)))
    {
        return Err(Error::Invalid("NETWORK_CREATE_PATH_INVALID").into());
    }
    let parent = output
        .parent()
        .ok_or(Error::Invalid("NETWORK_CREATE_PATH_INVALID"))?;
    match fs::symlink_metadata(output) {
        Ok(_) => return Err(Error::Invalid("NETWORK_CREATE_PATH_EXISTS").into()),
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
    let authority = bee_local_config::identity::create(&authority_path)?;
    fs::set_permissions(&authority_path, fs::Permissions::from_mode(0o600))?;
    File::open(&authority_path)?.sync_all()?;
    let network = network_id(&authority.public());
    let realm = bee_core::management::RealmId::try_from(nonzero()?)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid("CLOCK"))?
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
        network,
        epoch: 1,
        realm: Some(realm),
        name: Some(name.to_owned()),
        description: None,
        default_group,
        members: BTreeMap::new(),
        acl: BTreeMap::new(),
        packet_acl: Vec::new(),
        ip_pools,
        ip_reservations: BTreeMap::new(),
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
        .map_err(|_| Error::Invalid("NETWORK_CREATE_PATH_INVALID"))?;
    let to = CString::new(output.as_os_str().as_bytes())
        .map_err(|_| Error::Invalid("NETWORK_CREATE_PATH_INVALID"))?;
    if let Err(error) =
        bee_platform::fs::rename_noreplace(libc::AT_FDCWD, &from, libc::AT_FDCWD, &to)
    {
        return if error.kind() == std::io::ErrorKind::AlreadyExists {
            Err(Error::Invalid("NETWORK_CREATE_PATH_EXISTS").into())
        } else {
            Err(error.into())
        };
    }
    if let Err(error) = File::open(parent).and_then(|dir| dir.sync_all()) {
        if let Err(rollback) = fs::remove_dir_all(output) {
            return Err(
                UncertainOperation::ProvisionPublish
                    .caused_by_path(output, rollback)
                    .into(),
            );
        }
        return Err(error.into());
    }
    Ok(NetworkCreated {
        directory: output.to_path_buf(),
        network_id: network,
        authority_public: authority.public(),
        cidrs: values,
    })
}

/// 网络名称和默认组只属于离线签发目录，签名快照只含实际授权。
fn export_config(state: &State, config: &NetworkConfig) -> Result<Vec<u8>> {
    let exported = export_network_toml(state, config.network, config.epoch, config.realm)?;
    let mut doc = exported
        .parse::<toml_edit::DocumentMut>()
        .map_err(|_| Error::Invalid("BAD_NETWORK_CONFIG_TOML"))?;
    if let Some(name) = &config.name {
        doc["name"] = toml_edit::value(name.as_str());
    }
    if let Some(description) = &config.description {
        doc["description"] = toml_edit::value(description.as_str());
    }
    if let Some(group) = config.default_group {
        doc["default_group"] = toml_edit::value(i64::from(group.get()));
    }
    let bytes = doc.to_string().into_bytes();
    NetworkConfig::parse(&bytes)?;
    Ok(bytes)
}
