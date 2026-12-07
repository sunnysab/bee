//! Offline governance and certificate issuance for one member.
use super::{hex, write_file};
use bee_core::{
    Error, Result,
    identity::{network_id, node_id},
    ipam::Cidr,
    management::{
        Action, AddMember, ClaimKind, Claims, Effect, Op, PERMANENT, PoolKind, PutAclRule,
        ReserveAddress, State, node_resource,
    },
    membership::{Ticket, TicketClaims},
};
use bee_node::network_config::{NetworkConfig, export_network_toml};
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fs::{self, DirBuilder, File, OpenOptions},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

pub(in crate::cli) fn dispatch(command: &str, args: &[String]) -> ExitCode {
    match add_arguments(args, command == "refresh") {
        Ok(path) => {
            println!("member package: {}", path.display());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!(
                "NETWORK_MEMBER_{}_FAILED: {error}",
                command.to_ascii_uppercase()
            );
            ExitCode::FAILURE
        }
    }
}

fn add_arguments(args: &[String], refresh: bool) -> Result<PathBuf> {
    let mut network = None;
    let mut public = None;
    let mut address = None;
    let mut out = None;
    let mut relay = false;
    let mut data = true;
    let mut valid = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--network" if network.is_none() => {
                network = Some(
                    iter.next()
                        .ok_or(Error::Invalid("BAD_PROVISION_ARGUMENTS"))?,
                )
            }
            "--public" if public.is_none() => {
                public = Some(
                    iter.next()
                        .ok_or(Error::Invalid("BAD_PROVISION_ARGUMENTS"))?,
                )
            }
            "--address" if !refresh && address.is_none() => {
                address = Some(
                    iter.next()
                        .ok_or(Error::Invalid("BAD_PROVISION_ARGUMENTS"))?
                        .parse::<IpAddr>()
                        .map_err(|_| Error::Invalid("NETWORK_BAD_ADDRESS"))?,
                )
            }
            "--out" if out.is_none() => {
                out = Some(PathBuf::from(
                    iter.next()
                        .ok_or(Error::Invalid("BAD_PROVISION_ARGUMENTS"))?,
                ))
            }
            "--relay" if !refresh && !relay => relay = true,
            "--no-data" if !refresh && data => data = false,
            "--valid-seconds" if !refresh && valid.is_none() => {
                valid = Some(
                    iter.next()
                        .ok_or(Error::Invalid("BAD_PROVISION_ARGUMENTS"))?
                        .parse()
                        .map_err(|_| Error::Invalid("BAD_PROVISION_ARGUMENTS"))?,
                );
            }
            _ => return Err(Error::Invalid("BAD_PROVISION_ARGUMENTS")),
        }
    }
    let valid = valid.unwrap_or(3600);
    if !(1..=3600).contains(&valid) {
        return Err(Error::Invalid("BAD_PROVISION_ARGUMENTS"));
    }
    let text = public.ok_or(Error::Invalid("BAD_PROVISION_ARGUMENTS"))?;
    if text.len() != 64 || !text.is_ascii() {
        return Err(Error::Invalid("BAD_PUBLIC_KEY"));
    }
    let mut subject = [0; 32];
    for (i, byte) in subject.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16)
            .map_err(|_| Error::Invalid("BAD_PUBLIC_KEY"))?;
    }
    if subject == [0; 32] {
        return Err(Error::Invalid("BAD_PUBLIC_KEY"));
    }
    let network = network.ok_or(Error::Invalid("BAD_PROVISION_ARGUMENTS"))?;
    let out = if refresh {
        out.ok_or(Error::Invalid("BAD_PROVISION_ARGUMENTS"))?
    } else {
        out.unwrap_or_else(|| PathBuf::from(format!("member-{}", hex(&node_id(&subject)))))
    };
    add(
        refresh,
        Path::new(network),
        subject,
        address,
        (relay, data),
        valid,
        &out,
    )?;
    Ok(out)
}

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
    // SAFETY: both strings are NUL-terminated and renameat2 does not retain the pointers.
    if unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

fn publish_directory(from: &Path, to: &Path) -> Result<()> {
    let from = CString::new(from.as_os_str().as_bytes())
        .map_err(|_| Error::Invalid("NETWORK_CREATE_PATH_INVALID"))?;
    let to = CString::new(to.as_os_str().as_bytes())
        .map_err(|_| Error::Invalid("NETWORK_CREATE_PATH_INVALID"))?;
    bee_node::fs::rename_noreplace(libc::AT_FDCWD, &from, libc::AT_FDCWD, &to)?;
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
fn member_acl(subject: [u8; 32], destination: [u8; 32]) -> Action {
    let mut hash = Sha256::new();
    hash.update(b"bee-member-acl-v1\0");
    hash.update(subject);
    hash.update(destination);
    Action::PutAclRule(PutAclRule {
        rule: hash.finalize()[..16].try_into().expect("fixed rule size"),
        subject,
        resource: node_resource(&destination),
        effect: Effect::Allow,
        valid_until: PERMANENT,
    })
}

fn add(
    refresh: bool,
    directory: &Path,
    subject: [u8; 32],
    requested: Option<IpAddr>,
    permissions: (bool, bool),
    valid: u64,
    out: &Path,
) -> Result<()> {
    let (relay, data) = permissions;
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
    let authority = bee_node::identity::load(&directory.join("authority.identity"))?;
    let original_config = fs::read(directory.join("network.toml"))?;
    let config = NetworkConfig::parse(&original_config)?;
    if config.network != network_id(&authority.public()) {
        return Err(Error::Invalid("NETWORK_AUTHORITY_MISMATCH"));
    }
    let realm = config
        .realm
        .ok_or(Error::Invalid("NETWORK_REALM_REQUIRED"))?;
    let mut state = State::new(config.network, authority.public(), config.epoch)?;
    let original_snapshot = fs::read(directory.join("genesis.snap"))?;
    state.install_snapshot(&original_snapshot)?;
    let node = node_id(&subject);
    let member = state
        .configured_members()
        .into_iter()
        .find(|member| member.node == node);
    if refresh && member.is_none() {
        return Err(Error::Invalid("NETWORK_MEMBER_NOT_FOUND"));
    }
    if !refresh && member.is_some() {
        return Err(Error::Invalid("NETWORK_MEMBER_EXISTS"));
    }
    if refresh
        && !state.claims().iter().any(|claim| {
            claim.node == node && claim.realm == realm && claim.kind == ClaimKind::Static
        })
    {
        return Err(Error::Invalid("NETWORK_MEMBER_NO_ADDRESS"));
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid("CLOCK"))?
        .as_secs();
    if !refresh {
        let claims = state.claims();
        let mut pools = state.pools();
        pools.sort_by_key(|pool| pool.pool);
        let mut chosen = None;
        for pool in pools
            .iter()
            .filter(|pool| pool.kind == PoolKind::Member && pool.realm == realm)
        {
            let cidr = Cidr::new(pool.address, pool.prefix_len)?;
            let candidate = if let Some(address) = requested {
                (cidr.usable(address)
                    && !claims
                        .iter()
                        .any(|c| c.address == address && c.realm == realm))
                .then_some(address)
            } else {
                let (start, v4) = match pool.address {
                    IpAddr::V4(a) => (u128::from(u32::from(a)), true),
                    IpAddr::V6(a) => (u128::from(a), false),
                };
                (0..=claims.len() + 2)
                    .filter_map(|offset| start.checked_add(offset as u128))
                    .filter_map(|n| {
                        if v4 {
                            u32::try_from(n).ok().map(|n| IpAddr::V4(Ipv4Addr::from(n)))
                        } else {
                            Some(IpAddr::V6(Ipv6Addr::from(n)))
                        }
                    })
                    .find(|address| {
                        cidr.usable(*address)
                            && !claims
                                .iter()
                                .any(|c| c.address == *address && c.realm == realm)
                    })
            };
            if let Some(address) = candidate {
                chosen = Some((pool.pool, address));
                break;
            }
        }
        let (pool, address) = chosen.ok_or(Error::Invalid("NETWORK_NO_ADDRESS"))?;
        let mut claim = bee_core::random::<32>()?;
        while claim == [0; 32] || claims.iter().any(|c| c.claim == claim) {
            claim = bee_core::random::<32>()?;
        }
        let peers = state.configured_members();
        let actions = [
            Action::AddMember(AddMember {
                node,
                expires: PERMANENT,
                relay,
                data,
            }),
            Action::ReserveAddress(ReserveAddress {
                claim,
                realm,
                pool,
                node,
                address,
                kind: ClaimKind::Static,
                generation: 1,
                valid_until: PERMANENT,
            }),
        ]
        .into_iter()
        .chain(
            peers
                .into_iter()
                .flat_map(|peer| [member_acl(node, peer.node), member_acl(peer.node, node)]),
        );
        for action in actions {
            let op = Op::signed(
                &authority,
                Claims {
                    network: config.network,
                    epoch: config.epoch,
                    author_seq: state.next_root_sequence()?,
                    issued: now,
                    expires: PERMANENT,
                    capability_proof: [0; 32],
                    parents: Vec::new(),
                },
                action,
            )?;
            let commit = state.prepare(op, &authority, now)?;
            state.accept(commit)?;
        }
    }
    let revision = reserve_revision(&directory, &node, refresh)?;
    let (relay, data) = member.map_or((relay, data), |member| (member.relay, member.data));
    let (invite, certificate) = issue_tickets(
        &authority,
        TicketClaims {
            network: config.network,
            subject,
            revision,
            not_before: now,
            expires: now.checked_add(valid).ok_or(Error::Invalid("CLOCK"))?,
            relay,
            data,
            revoked: false,
        },
    )?;
    let (snapshot, config_bytes) = if refresh {
        (original_snapshot, original_config)
    } else {
        let snapshot = state.compact(&authority)?;
        let exported = export_network_toml(&state, config.network, config.epoch, Some(realm))?;
        let mut doc = exported
            .parse::<toml_edit::DocumentMut>()
            .map_err(|_| Error::Invalid("BAD_NETWORK_CONFIG_TOML"))?;
        if let Some(name) = config.name {
            doc["name"] = toml_edit::value(name);
        }
        if let Some(description) = config.description {
            doc["description"] = toml_edit::value(description);
        }
        (snapshot, doc.to_string().into_bytes())
    };
    let template = format!(
        "identity_file = \"/var/lib/bee/identity\"\nticket_file = \"/var/lib/bee/member.tckt\"\nroots = [\"{}\"]\nstate_dir = \"/var/lib/bee/state\"\nbind = [\"eth0:51820\"] # Replace with this device's interface and port.\ncontrol_socket = \"/run/bee/member.sock\"\ninitialize = true\nbootstraps = [] # Add peer tickets and endpoints for multiple members.\n\n[management]\nstate_file = \"/var/lib/bee/state/management.state\"\nroot = \"{}\"\nepoch = {}\nrealm = \"{}\"\ninitialize = false\n",
        hex(&authority.public()),
        hex(&authority.public()),
        config.epoch,
        hex(&realm)
    );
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
            let _ = fs::remove_dir_all(out);
        }
        return Err(error);
    }
    if File::open(network_parent)
        .and_then(|dir| dir.sync_all())
        .is_err()
        || File::open(&output_parent)
            .and_then(|dir| dir.sync_all())
            .is_err()
    {
        return Err(Error::Invalid("PROVISION_PUBLISH_UNCERTAIN"));
    }
    Ok(())
}
