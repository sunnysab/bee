//! Explicit offline identity creation and Authority ticket issuance.
use mesh_core::{
    Error, Result,
    identity::{network_id, node_id},
    membership::{TICKET_LEN, Ticket, TicketClaims},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    ffi::CString,
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_CONFIG: usize = 64 * 1024;

fn bad() -> Error {
    Error::Invalid("BAD_PROVISION_CONFIG")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn decode(value: &str) -> Result<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(bad());
    }
    let mut bytes = [0; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).map_err(|_| bad())?;
    }
    Ok(bytes)
}

fn absolute(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(bad());
    }
    Ok(())
}

fn read_config(path: &Path) -> Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    // SAFETY: geteuid reads only this process's effective uid.
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o777 != 0o600
        || metadata.len() > MAX_CONFIG as u64
    {
        return Err(Error::Invalid("UNSAFE_PROVISION_CONFIG_FILE"));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX_CONFIG as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_CONFIG {
        return Err(bad());
    }
    Ok(bytes)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueConfig {
    authority_file: PathBuf,
    output_file: PathBuf,
    network: String,
    subject_public: String,
    revision: u64,
    not_before: u64,
    expires: u64,
    relay: bool,
    data: bool,
    revoked: bool,
}

fn publish_ticket(path: &Path, bytes: &[u8]) -> Result<()> {
    let leaf = path
        .as_os_str()
        .as_bytes()
        .rsplit(|byte| *byte == b'/')
        .next()
        .filter(|leaf| !leaf.is_empty() && *leaf != b"." && *leaf != b"..")
        .ok_or_else(bad)?;
    let parent = std::fs::canonicalize(path.parent().ok_or_else(bad)?)?;
    let destination = parent.join(std::ffi::OsStr::from_bytes(leaf));
    match std::fs::symlink_metadata(&destination) {
        Ok(_) => {
            return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists).into());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let temporary = parent.join(format!(
        ".bee-ticket-{}-{}",
        std::process::id(),
        hex(&mesh_core::random::<16>()?),
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temporary)?;
    let mut published = false;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        let source = CString::new(temporary.as_os_str().as_bytes()).map_err(|_| bad())?;
        let target = CString::new(destination.as_os_str().as_bytes()).map_err(|_| bad())?;
        // SAFETY: both NUL-terminated paths remain live for renameat2. NOREPLACE
        // makes a concurrent destination creation an error instead of an overwrite.
        let renamed = unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                source.as_ptr(),
                libc::AT_FDCWD,
                target.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if renamed != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        published = true;
        File::open(&parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| Error::Invalid("PROVISION_PUBLISH_UNCERTAIN"))?;
        Ok(())
    })();
    if !published {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

fn issue(path: &Path) -> Result<Value> {
    let config: IssueConfig = serde_json::from_slice(&read_config(path)?).map_err(|_| bad())?;
    absolute(&config.authority_file)?;
    absolute(&config.output_file)?;
    let network = decode(&config.network)?;
    let subject = decode(&config.subject_public)?;
    let authority = mesh_lab::identity::load(&config.authority_file)?;
    let claims = TicketClaims {
        network,
        subject,
        revision: config.revision,
        not_before: config.not_before,
        expires: config.expires,
        relay: config.relay,
        data: config.data,
        revoked: config.revoked,
    };
    let ticket = Ticket::sign(claims, &authority)?;
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid("CLOCK"))?
        .as_secs();
    ticket.verify(network, &[authority.public()], wall)?;
    let bytes = ticket.encode()?;
    debug_assert_eq!(bytes.len(), TICKET_LEN);
    publish_ticket(&config.output_file, &bytes)?;
    Ok(json!({
        "event": "ticket_issued",
        "node": hex(&node_id(&subject)),
        "public": hex(&subject),
        "network": hex(&network),
        "revision": config.revision,
        "expires": config.expires,
        "relay": config.relay,
        "data": config.data,
        "revoked": config.revoked,
    }))
}

pub(super) fn run(mode: &str, path: &Path) -> Result<Value> {
    absolute(path)?;
    if mode == "ticket-issue" {
        return issue(path);
    }
    let (identity, event) = match mode {
        "identity-create" => (mesh_lab::identity::create(path)?, "identity_created"),
        "identity-show" => (mesh_lab::identity::load(path)?, "identity_info"),
        _ => return Err(bad()),
    };
    let public = identity.public();
    Ok(json!({
        "event": event,
        "public": hex(&public),
        "node": hex(&identity.id()),
        "network": hex(&network_id(&public)),
    }))
}
