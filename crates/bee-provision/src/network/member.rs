//! Offline governance and certificate issuance for one member.
use super::{hex, write_file};
use crate::device::{protected, remove_and_sync};
use bee_core::RpcFailure;
use bee_core::network_config::NetworkConfig;
use bee_core::{
    Error, Result, UncertainOperation,
    identity::{network_id, node_id},
    ipam::Cidr,
    management::{
        ALLOCATE_OWN_ADDRESS, Action, AddMember, AddressClaimKind, GrantCapability, Op,
        OperationClaims, PERMANENT, PoolKind, ReserveAddress, Scope, State, principal_id,
    },
    membership::{Ticket, TicketClaims},
};
use bee_local_config::network_config;
use std::num::NonZeroU32;
use std::{
    ffi::CString,
    fs::{self, DirBuilder, File, OpenOptions},
    net::IpAddr,
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

// Keep the complete network directory as one version so the two declarations switch together.
fn copy_directory(source: &Path, target: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(source)?;
    DirBuilder::new()
        .mode(metadata.permissions().mode() & 0o777)
        .create(target)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let from = entry.path();
        let to = target.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_dir() {
            copy_directory(&from, &to)?;
        } else if kind.is_file() || kind.is_symlink() {
            fs::hard_link(&from, &to)?;
        } else {
            return Err(Error::Invalid("NETWORK_UNSUPPORTED_FILE"));
        }
    }
    File::open(target)?.sync_all()?;
    Ok(())
}

fn exchange(from: &Path, to: &Path) -> Result<()> {
    let from = CString::new(from.as_os_str().as_bytes())
        .map_err(|_| Error::Invalid("NETWORK_CREATE_PATH_INVALID"))?;
    let to = CString::new(to.as_os_str().as_bytes())
        .map_err(|_| Error::Invalid("NETWORK_CREATE_PATH_INVALID"))?;
    bee_platform::fs::rename_exchange(libc::AT_FDCWD, &from, libc::AT_FDCWD, &to)?;
    Ok(())
}

fn publish_directory(from: &Path, to: &Path) -> Result<()> {
    let from = CString::new(from.as_os_str().as_bytes())
        .map_err(|_| Error::Invalid("NETWORK_CREATE_PATH_INVALID"))?;
    let to = CString::new(to.as_os_str().as_bytes())
        .map_err(|_| Error::Invalid("NETWORK_CREATE_PATH_INVALID"))?;
    bee_platform::fs::rename_noreplace(libc::AT_FDCWD, &from, libc::AT_FDCWD, &to)?;
    Ok(())
}

// Reserve revisions before publishing tickets, so a failed publication cannot reuse them.
fn reserve_revision(directory: &Path, node: &[u8; 32], existing: bool) -> Result<u64> {
    let revisions = directory.join("members");
    fs::create_dir_all(&revisions)?;
    let path = revisions.join(format!("{}.revision", hex(node)));
    let previous = match fs::read_to_string(&path) {
        Ok(value) => value
            .trim()
            .parse::<u64>()
            .map_err(|_| Error::Invalid("NETWORK_BAD_REVISION"))?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if existing {
                2
            } else {
                0
            }
        }
        Err(error) => return Err(error.into()),
    };
    let invite = previous
        .checked_add(1)
        .ok_or(Error::Invalid("NETWORK_REVISION_EXHAUSTED"))?;
    let certificate = invite
        .checked_add(1)
        .ok_or(Error::Invalid("NETWORK_REVISION_EXHAUSTED"))?;
    let temporary =
        super::Temporary(revisions.join(format!(".revision-{}", hex(&bee_core::random::<16>()?))));
    write_file(&temporary.0, certificate.to_string().as_bytes())?;
    fs::rename(&temporary.0, path)?;
    File::open(&revisions)?.sync_all()?;
    File::open(directory)?.sync_all()?;
    Ok(invite)
}

fn issue_tickets(
    authority: &bee_core::identity::Identity,
    mut ticket: TicketClaims,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let invite = Ticket::sign(ticket.clone(), authority)?.encode()?;
    ticket.revision += 1;
    ticket.expires = PERMANENT;
    let certificate = Ticket::sign(ticket, authority)?.encode()?;
    Ok((invite, certificate))
}

/// 离线签发时的业务访问范围。只有签入成员声明的组号参与运行时授权。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberAccess {
    NoData,
    ExplicitOnly,
    NetworkDefault,
    Group(NonZeroU32),
}

/// 离线签发成员包所需的参数。
pub struct MemberAdd<'a> {
    pub network: &'a Path,
    pub public: [u8; 32],
    pub address: Option<IpAddr>,
    pub relay: bool,
    pub access: MemberAccess,
    pub valid_seconds: u64,
    pub out: &'a Path,
}

/// Issued member package and assigned identity and address.
pub struct MemberPackage {
    pub directory: PathBuf,
    pub node_id: [u8; 32],
    pub address: Option<IpAddr>,
    pub revision: u64,
}

/// Adds a member and publishes its package.
pub fn add_member(spec: &MemberAdd<'_>) -> Result<MemberPackage> {
    if spec.public == [0; 32] {
        return Err(Error::Rpc(RpcFailure::BadPublicKey));
    }
    if !(1..=3600).contains(&spec.valid_seconds) {
        return Err(Error::Invalid("BAD_PROVISION_ARGUMENTS"));
    }
    issue(spec.network, spec.public, spec.out, Some(spec))
}

/// 刷新票据和快照，不改变成员授权。
pub fn refresh_member(network: &Path, public: [u8; 32], out: &Path) -> Result<MemberPackage> {
    if public == [0; 32] {
        return Err(Error::Rpc(RpcFailure::BadPublicKey));
    }
    issue(network, public, out, None)
}

fn issue(
    directory: &Path,
    subject: [u8; 32],
    out: &Path,
    addition: Option<&MemberAdd<'_>>,
) -> Result<MemberPackage> {
    let refresh = addition.is_none();
    let valid = addition.map_or(3600, |spec| spec.valid_seconds);
    let directory = fs::canonicalize(directory)?;
    let network_parent = directory
        .parent()
        .ok_or(Error::Invalid("NETWORK_CREATE_PATH_INVALID"))?;
    let network_name = directory
        .file_name()
        .ok_or(Error::Invalid("NETWORK_CREATE_PATH_INVALID"))?;
    let lock_path = network_parent.join(format!(
        ".bee-member-add-{}.lock",
        hex(network_name.as_bytes())
    ));
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(lock_path)?;
    // SAFETY: flock is called with a live file descriptor; the lock lasts until it closes.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let authority = bee_local_config::identity::load(&directory.join("authority.identity"))?;
    let original_config = protected(
        &directory.join("network.toml"),
        NetworkConfig::MAX_BYTES,
        "UNSAFE_NETWORK_PROFILE_FILE",
    )?;
    let config = network_config::parse(&original_config)?;
    if config.network != network_id(&authority.public()) {
        return Err(Error::Invalid("NETWORK_AUTHORITY_MISMATCH"));
    }
    let realm = config
        .realm
        .ok_or(Error::Invalid("NETWORK_REALM_REQUIRED"))?;
    let mut state = State::new(config.network, authority.public(), config.epoch)?;
    let original_snapshot = protected(
        &directory.join("genesis.snap"),
        bee_core::management::MAX_SNAPSHOT,
        "UNSAFE_GOVERNANCE_SNAPSHOT",
    )?;
    state.install_snapshot(&original_snapshot)?;
    let node = node_id(&subject);
    if !refresh && state.configured_member(&node).is_some() {
        return Err(Error::Invalid("NETWORK_MEMBER_EXISTS"));
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid("CLOCK"))?
        .as_secs();
    if let Some(spec) = addition {
        let group = match spec.access {
            MemberAccess::NetworkDefault => config.default_group,
            MemberAccess::Group(id) => Some(id),
            MemberAccess::ExplicitOnly | MemberAccess::NoData => None,
        };
        let member = AddMember {
            group,
            node,
            expires: PERMANENT,
            relay: spec.relay,
            data: spec.access != MemberAccess::NoData,
        };
        let claims = state.claims();
        let actions = match spec.address {
            Some(address) => {
                let mut pools = state.pools();
                pools.sort_by_key(|pool| pool.pool);
                let chosen = pools
                    .iter()
                    .filter(|pool| pool.kind == PoolKind::Member && pool.realm == realm)
                    .find_map(|pool| {
                        let cidr = Cidr::new(pool.address, pool.prefix_len).ok()?;
                        (cidr.usable(address)
                            && !claims
                                .iter()
                                .any(|claim| claim.address == address && claim.realm == realm))
                        .then_some((pool.pool, address))
                    })
                    .ok_or(Error::Invalid("NETWORK_NO_ADDRESS"))?;
                let (pool, address) = chosen;
                let claim = loop {
                    if let Some(id) = bee_core::management::AddressClaimId::new(bee_core::random()?)
                        && !claims.iter().any(|entry| entry.claim == id)
                    {
                        break id;
                    }
                };
                vec![
                    Action::AddMember(member),
                    Action::ReserveAddress(ReserveAddress {
                        claim,
                        realm,
                        pool,
                        node,
                        address,
                        kind: AddressClaimKind::Static,
                        generation: 1,
                        valid_until: PERMANENT,
                    }),
                ]
            }
            None if !member.data => vec![Action::AddMember(member)],
            None => {
                if !state
                    .pools()
                    .iter()
                    .any(|pool| pool.kind == PoolKind::Member && pool.realm == realm)
                {
                    return Err(Error::Invalid("NETWORK_NO_ADDRESS"));
                }
                vec![
                    Action::AddMember(member),
                    Action::GrantCapability(GrantCapability {
                        subject: principal_id(&subject),
                        mask: ALLOCATE_OWN_ADDRESS,
                        scope: Scope::Network,
                        not_before: now,
                        expires: PERMANENT,
                    }),
                ]
            }
        };
        for action in actions {
            let op = Op::signed(
                &authority,
                OperationClaims {
                    network: config.network,
                    epoch: config.epoch,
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
    }
    let member = state
        .member(&node, now)
        .ok_or(Error::Invalid("NETWORK_MEMBER_NOT_FOUND"))?;
    let address = state
        .claims()
        .into_iter()
        .find(|claim| claim.node == node && claim.realm == realm && claim.kind.is_static())
        .map(|claim| claim.address);
    let revision = reserve_revision(&directory, &node, refresh)?;
    let (invite, certificate) = issue_tickets(
        &authority,
        TicketClaims {
            network: config.network,
            subject,
            revision,
            not_before: now,
            expires: now.checked_add(valid).ok_or(Error::Invalid("CLOCK"))?,
            relay: member.relay,
            data: member.data,
            revoked: false,
        },
    )?;
    let (snapshot, config_bytes) = if refresh {
        (original_snapshot, original_config)
    } else {
        let snapshot = state.compact(&authority)?;
        (snapshot, super::export_config(&state, &config)?)
    };
    // 包只声明需要核对的治理根，监听和本地路径由设备生成。
    let template = format!("[management]\nroot = \"{}\"\n", hex(&authority.public()));
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let output_parent = fs::canonicalize(parent)?;
    let within_network = output_parent
        .strip_prefix(&directory)
        .ok()
        .map(Path::to_path_buf);
    let stage_parent = if within_network.is_some() {
        network_parent
    } else {
        parent
    };
    let stage = stage_parent.join(format!(".bee-member-{}", hex(&bee_core::random::<16>()?)));
    DirBuilder::new().mode(0o700).create(&stage)?;
    let stage = super::Temporary(stage);
    fs::set_permissions(&stage.0, fs::Permissions::from_mode(0o700))?;
    for (name, bytes) in [
        ("invite.tckt", invite.as_slice()),
        ("member.tckt", certificate.as_slice()),
        ("governance.snap", snapshot.as_slice()),
        ("network.toml", config_bytes.as_slice()),
        ("member.toml.template", template.as_bytes()),
    ] {
        write_file(&stage.0.join(name), bytes)?;
    }
    File::open(&stage.0)?.sync_all()?;
    let output_name = out
        .file_name()
        .ok_or(Error::Invalid("NETWORK_MEMBER_PACKAGE_PATH"))?;
    let network_stage = super::Temporary(network_parent.join(format!(
        ".bee-network-update-{}",
        hex(&bee_core::random::<16>()?)
    )));
    copy_directory(&directory, &network_stage.0)?;
    if !refresh {
        fs::remove_file(network_stage.0.join("genesis.snap"))?;
        fs::remove_file(network_stage.0.join("network.toml"))?;
        write_file(&network_stage.0.join("genesis.snap"), &snapshot)?;
        write_file(&network_stage.0.join("network.toml"), &config_bytes)?;
    }
    File::open(&network_stage.0)?.sync_all()?;
    if let Some(relative) = &within_network {
        let staged_parent = network_stage.0.join(relative);
        publish_directory(&stage.0, &staged_parent.join(output_name))?;
        File::open(staged_parent)?.sync_all()?;
    } else {
        publish_directory(&stage.0, out)?;
    }
    if let Err(error) = exchange(&network_stage.0, &directory) {
        if within_network.is_none() {
            return match remove_and_sync(&[], &[out]) {
                Ok(()) => Err(error),
                Err(cleanup) => Err(UncertainOperation::ProvisionPublish
                    .caused_by_path_with_cleanup(out, error, cleanup)),
            };
        }
        return Err(error);
    }
    if let Err(error) = File::open(network_parent).and_then(|dir| dir.sync_all()) {
        return Err(UncertainOperation::ProvisionPublish.caused_by_path(network_parent, error));
    }
    if let Err(error) = File::open(&output_parent).and_then(|dir| dir.sync_all()) {
        return Err(UncertainOperation::ProvisionPublish.caused_by_path(&output_parent, error));
    }
    Ok(MemberPackage {
        directory: out.to_path_buf(),
        node_id: node,
        address,
        revision,
    })
}
