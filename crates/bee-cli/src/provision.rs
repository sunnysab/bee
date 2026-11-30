//! Explicit offline identity creation and Authority ticket issuance.
//!
//! Two operator-facing shapes share the same checks: `ticket-issue <config>` reads one TOML
//! document, and `ticket-issue --authority … --network … --subject … --out …` takes the same
//! fields as options, so a ticket can be signed without writing a TOML file by hand. Both build
//! one `TicketClaims`, then sign, self-verify and publish through the same code.
//!
//! `network-profile` writes the administrator document a device needs before `join`. It pins the
//! signing identity itself as the Authority, derives the NetworkID from that public key, and
//! refuses to publish anything the existing `onboarding::Profile` checks would reject.
use bee_core::{
    Error, Result,
    identity::{network_id, node_id},
    membership::{TICKET_LEN, Ticket, TicketClaims},
    transport::is_unicast_target,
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
/// `--valid-seconds` bound: a short-lived ticket never outlives one hour.
const MAX_VALID_SECONDS: u64 = 3600;
/// Repeated `--endpoint`, matching the member configuration's own bootstrap endpoint limit.
const MAX_ENDPOINTS: usize = 4;
/// Repeated `--dht-bootstrap`, matching the member configuration's `dht.bootstrap`.
const MAX_DHT_BOOTSTRAP: usize = 8;
const DEFAULT_ALIAS: &str = "bee";

fn bad() -> Error {
    Error::Invalid("BAD_PROVISION_CONFIG")
}

fn bad_arguments() -> Error {
    Error::Invalid("BAD_PROVISION_ARGUMENTS")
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

fn wall() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid("CLOCK"))
        .map(|elapsed| elapsed.as_secs())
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
    #[serde(default = "never_expires", deserialize_with = "deserialize_expires")]
    expires: u64,
    relay: bool,
    data: bool,
    revoked: bool,
}

fn never_expires() -> u64 {
    u64::MAX
}

fn deserialize_expires<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<u64, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Expires {
        Integer(u64),
        Text(String),
    }
    match Expires::deserialize(deserializer)? {
        Expires::Integer(value) => Ok(value),
        Expires::Text(value) if value == "never" => Ok(u64::MAX),
        Expires::Text(_) => Err(serde::de::Error::custom("expected an integer or 'never'")),
    }
}

/// Atomic, never-overwriting publication: one temporary file in the target directory, then
/// `renameat2(NOREPLACE)` so a concurrent creation is an error instead of a replacement.
fn publish(path: &Path, bytes: &[u8], prefix: &str) -> Result<()> {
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
        ".{prefix}-{}-{}",
        std::process::id(),
        hex(&bee_core::random::<16>()?),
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

fn publish_ticket(path: &Path, bytes: &[u8]) -> Result<()> {
    publish(path, bytes, "bee-ticket")
}

/// The one claim-to-ticket path both `ticket-issue` shapes share.
fn issue_claims(authority_file: &Path, output_file: &Path, claims: TicketClaims) -> Result<Value> {
    absolute(authority_file)?;
    absolute(output_file)?;
    let authority = bee_node::identity::load(authority_file)?;
    let (network, subject) = (claims.network, claims.subject);
    let (revision, expires) = (claims.revision, claims.expires);
    let (relay, data, revoked) = (claims.relay, claims.data, claims.revoked);
    let ticket = Ticket::sign(claims, &authority)?;
    ticket.verify(network, &[authority.public()], wall()?)?;
    let bytes = ticket.encode()?;
    debug_assert_eq!(bytes.len(), TICKET_LEN);
    publish_ticket(output_file, &bytes)?;
    Ok(json!({
        "event": "ticket_issued",
        "node": hex(&node_id(&subject)),
        "public": hex(&subject),
        "network": hex(&network),
        "revision": revision,
        "expires": expires,
        "relay": relay,
        "data": data,
        "revoked": revoked,
    }))
}

fn issue(path: &Path) -> Result<Value> {
    let config: IssueConfig =
        bee_node::toml_config::deserialize(&read_config(path)?).map_err(|_| bad())?;
    issue_claims(
        &config.authority_file,
        &config.output_file,
        TicketClaims {
            network: decode(&config.network)?,
            subject: decode(&config.subject_public)?,
            revision: config.revision,
            not_before: config.not_before,
            expires: config.expires,
            relay: config.relay,
            data: config.data,
            revoked: config.revoked,
        },
    )
}

/// `ticket-issue --authority FILE --network HEX --subject HEX --out FILE`
/// `[--revision N] [--valid-seconds N] [--relay] [--no-data] [--revoked]`.
///
/// The four required options are positional; every optional one may follow in any order, and a
/// repeated, unknown or valueless option is a refused shape rather than a silently ignored one.
fn issue_arguments(arguments: &[String]) -> Result<Value> {
    let (authority, rest) = option(arguments, "--authority")?;
    let (network, rest) = option(rest, "--network")?;
    let (subject, rest) = option(rest, "--subject")?;
    let (output, rest) = option(rest, "--out")?;
    let mut revision = None;
    let mut valid_seconds = None;
    let mut relay = false;
    let mut without_data = false;
    let mut revoked = false;
    let mut index = 0;
    while index < rest.len() {
        let flag = rest[index].as_str();
        index += 1;
        match flag {
            "--revision" if revision.is_none() => {
                revision = Some(
                    rest.get(index)
                        .map(String::as_str)
                        .ok_or_else(bad_arguments)?,
                );
                index += 1;
            }
            "--valid-seconds" if valid_seconds.is_none() => {
                valid_seconds = Some(
                    rest.get(index)
                        .map(String::as_str)
                        .ok_or_else(bad_arguments)?,
                );
                index += 1;
            }
            "--relay" if !relay => relay = true,
            "--no-data" if !without_data => without_data = true,
            "--revoked" if !revoked => revoked = true,
            _ => return Err(bad_arguments()),
        }
    }
    let revision = match revision {
        None => 1,
        Some(value) => value.parse::<u64>().map_err(|_| bad_arguments())?,
    };
    let now = wall()?;
    let expires = match valid_seconds {
        None => u64::MAX,
        Some(value) => {
            let seconds = value.parse::<u64>().map_err(|_| bad_arguments())?;
            if !(1..=MAX_VALID_SECONDS).contains(&seconds) {
                return Err(bad_arguments());
            }
            now.saturating_add(seconds)
        }
    };
    issue_claims(
        Path::new(authority),
        Path::new(output),
        TicketClaims {
            network: decode(network)?,
            subject: decode(subject)?,
            revision,
            not_before: now,
            expires,
            relay,
            data: !without_data,
            revoked,
        },
    )
}

/// One pinned bootstrap and its candidate addresses, plus one profile that pins this Authority.
/// `bind` 是本机监听地址，`endpoints` 是对端 bootstrap 的地址，两个字段互不推导。
struct NetworkProfile {
    authority: PathBuf,
    bootstrap_public: String,
    bootstrap_ticket: PathBuf,
    bind: String,
    endpoints: Vec<String>,
    dht_bootstrap: Vec<String>,
    alias: String,
    output: PathBuf,
}

/// Whether one operator-supplied address may be published in a network profile.
///
/// Any unicast `ADDR:PORT` is accepted — loopback, private, shared and public alike. Wildcards,
/// multicast, broadcast and port zero are refused: they name no single peer, so a profile that
/// carried one could never describe a reachable bootstrap.
fn usable_address(text: &str) -> bool {
    text.parse::<std::net::SocketAddr>()
        .is_ok_and(is_unicast_target)
}

/// The same rule applied to a `HOST:PORT` that may name a literal address or a domain.
///
/// `onboarding::resolve` already accepts both when it reads a profile back, and the operator
/// documentation calls `--endpoint` a `HOST:PORT`, so `network-profile` resolves here too rather
/// than rejecting a name the loader would accept. A name that does not resolve is still an
/// invalid profile: the document has to name a peer this build can dial.
fn usable_endpoint(text: &str) -> bool {
    crate::onboarding::resolve_bootstrap(text)
        .is_some_and(|addresses| addresses.iter().all(|address| is_unicast_target(*address)))
}

/// The document exactly as `onboarding::Profile` reads it: every field name and shape matches
/// `RawProfile`, and nothing here is spelled another way.
fn network_profile_document(
    network: [u8; 32],
    authority: [u8; 32],
    request: &NetworkProfile,
) -> Value {
    let mut document = json!({
        "alias": request.alias,
        "network": hex(&network),
        "authorities": [hex(&authority)],
        "bootstrap": {
            "public": request.bootstrap_public,
            "ticket_file": request.bootstrap_ticket.to_string_lossy(),
        },
        "bind": [request.bind],
        "bootstrap_endpoints": request.endpoints,
    });
    if !request.dht_bootstrap.is_empty() {
        document["dht_bootstrap"] = json!(request.dht_bootstrap);
    }
    document
}

/// A generated profile never replaces an existing file, and every parent-directory rule matches
/// the loader: a real directory owned by root or the operator, not writable by group or other.
fn publish_network_profile(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or_else(bad)?;
    let metadata = std::fs::symlink_metadata(parent)
        .map_err(|_| Error::Invalid("UNSAFE_PROVISION_CONFIG_FILE"))?;
    // SAFETY: geteuid reads only this process's effective uid.
    let allowed = metadata.uid() == 0 || metadata.uid() == unsafe { libc::geteuid() };
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || !allowed
        || metadata.permissions().mode() & 0o022 != 0
    {
        return Err(Error::Invalid("UNSAFE_PROVISION_CONFIG_FILE"));
    }
    publish(path, bytes, "bee-network").map_err(|error| match error {
        Error::Io(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            Error::Invalid("NETWORK_PROFILE_EXISTS")
        }
        other => other,
    })
}

/// `network-profile --authority FILE --bootstrap-public HEX --bootstrap-ticket FILE --bind ADDR`
/// `--endpoint HOST:PORT [--endpoint HOST:PORT] [--dht-bootstrap IP:PORT]… [--alias NAME] <output>`.
///
/// `--bind` is this device's own listening address, while `--endpoint` is the pinned bootstrap's
/// address: they are different machines, so the two are never derived from one another. The
/// profile always pins a bootstrap, so at least one `--endpoint` is required and its absence is a
/// refused argument shape rather than a profile that points the peer at itself.
fn network_profile(arguments: &[String]) -> Result<Value> {
    let (authority, rest) = option(arguments, "--authority")?;
    let (bootstrap_public, rest) = option(rest, "--bootstrap-public")?;
    let (bootstrap_ticket, rest) = option(rest, "--bootstrap-ticket")?;
    let (bind, rest) = option(rest, "--bind")?;
    let (endpoints, rest) = repeated(rest, "--endpoint", MAX_ENDPOINTS)?;
    let (dht_bootstrap, rest) = repeated(rest, "--dht-bootstrap", MAX_DHT_BOOTSTRAP)?;
    let (alias, rest) = optional_option(rest, "--alias")?;
    let [output] = rest else {
        return Err(bad_arguments());
    };
    if endpoints.is_empty() {
        // A profile pins exactly one bootstrap, so its address is never optional here.
        return Err(bad_arguments());
    }
    // `--bind` names a local tuple this host will own, so it has to be a literal address;
    // each `--endpoint` names the bootstrap and may be written `HOST:PORT`, exactly as the
    // `join` loader reads it back. A wildcard, group or zero-port address is refused before any
    // file is created.
    if !usable_address(bind)
        || !endpoints.iter().all(|endpoint| usable_endpoint(endpoint))
        || !dht_bootstrap.iter().all(|dht| usable_address(dht))
    {
        return Err(Error::Invalid("NETWORK_PROFILE_INVALID"));
    }
    let request = NetworkProfile {
        authority: PathBuf::from(authority),
        bootstrap_public: bootstrap_public.to_owned(),
        bootstrap_ticket: PathBuf::from(bootstrap_ticket),
        bind: bind.to_owned(),
        endpoints: endpoints.iter().map(|value| (*value).to_owned()).collect(),
        dht_bootstrap: dht_bootstrap
            .iter()
            .map(|value| (*value).to_owned())
            .collect(),
        alias: alias.unwrap_or(DEFAULT_ALIAS).to_owned(),
        output: PathBuf::from(output),
    };
    absolute(&request.authority)?;
    absolute(&request.output)?;
    // The signing identity is this network's only Authority, so the NetworkID cannot be supplied
    // from outside: it is derived from that public key exactly as `join` will derive it.
    let signer = bee_node::identity::load(&request.authority)?;
    let public = signer.public();
    let network = network_id(&public);
    let source = network_profile_document(network, public, &request);
    let mut document = toml_edit::ser::to_document(&source).map_err(|_| bad())?;
    let bootstrap = std::mem::take(&mut document["bootstrap"])
        .into_table()
        .map_err(|_| bad())?;
    document["bootstrap"] = toml_edit::Item::Table(bootstrap);
    let first = document
        .iter()
        .find(|(_, item)| item.is_value())
        .map(|(key, _)| key.to_owned())
        .ok_or_else(bad)?;
    for (key, comment) in [
        ("alias", "网络配置别名，仅用于识别。"),
        ("network", "Authority 公钥派生的网络标识。"),
        ("authorities", "受信任的 Authority 公钥列表。"),
        ("bind", "本机监听地址列表。"),
        ("bootstrap_endpoints", "钉住的引导节点候选地址。"),
        ("dht_bootstrap", "私有 DHT 受信引导节点地址。"),
    ] {
        if document.contains_key(key) {
            let comment = if key == first {
                format!(
                    "管理员网络配置；请以 0600 权限保护此文件。\n可选 announce = true 开启 DHT 公告；未设置时关闭。\n{comment}"
                )
            } else {
                comment.to_owned()
            };
            bee_node::toml_config::comment_field(document.as_table_mut(), key, &comment)
                .map_err(|_| bad())?;
        }
    }
    let bootstrap = document["bootstrap"].as_table_mut().ok_or_else(bad)?;
    bee_node::toml_config::comment_section(bootstrap, "固定的引导节点身份和成员票据。");
    bee_node::toml_config::comment_field(bootstrap, "public", "引导节点的公钥。")
        .map_err(|_| bad())?;
    bee_node::toml_config::comment_field(bootstrap, "ticket_file", "引导节点票据的绝对路径。")
        .map_err(|_| bad())?;
    let bytes = document.to_string().into_bytes();
    // Review the exact bytes before anything is created: a rejected profile leaves no file behind.
    crate::onboarding::Profile::parse(&bytes)
        .map_err(|_| Error::Invalid("NETWORK_PROFILE_INVALID"))?;
    publish_network_profile(&request.output, &bytes)?;
    Ok(json!({
        "event": "network_profile_created",
        "network": hex(&network),
        "alias": request.alias,
        "authorities": [hex(&public)],
        "bootstrap": {
            "public": request.bootstrap_public,
            "ticket_file": request.bootstrap_ticket.to_string_lossy(),
        },
        "bootstrap_endpoints": request.endpoints,
        "path": request.output.to_string_lossy(),
        "next": "hand this profile and its bootstrap ticket to the device, then run bee join",
    }))
}

/// One `--name VALUE` option from the front of the list. Anything else is a refused shape.
fn option<'a>(arguments: &'a [String], name: &str) -> Result<(&'a str, &'a [String])> {
    match arguments {
        [flag, value, rest @ ..] if flag.as_str() == name => Ok((value.as_str(), rest)),
        _ => Err(bad_arguments()),
    }
}

/// The same shape, but an absent option is simply absent.
fn optional_option<'a>(
    arguments: &'a [String],
    name: &str,
) -> Result<(Option<&'a str>, &'a [String])> {
    match arguments {
        [flag, value, rest @ ..] if flag.as_str() == name => Ok((Some(value.as_str()), rest)),
        _ => Ok((None, arguments)),
    }
}

/// Up to `max` occurrences of a repeated option, in submission order.
fn repeated<'a>(
    arguments: &'a [String],
    name: &str,
    max: usize,
) -> Result<(Vec<&'a str>, &'a [String])> {
    let mut values = Vec::new();
    let mut rest = arguments;
    loop {
        match rest {
            [flag, value, tail @ ..] if flag.as_str() == name => {
                if values.len() == max {
                    return Err(bad_arguments());
                }
                values.push(value.as_str());
                rest = tail;
            }
            _ => break,
        }
    }
    Ok((values, rest))
}

pub(super) fn run(mode: &str, path: &Path) -> Result<Value> {
    absolute(path)?;
    if mode == "ticket-issue" {
        return issue(path);
    }
    let (identity, event) = match mode {
        "identity-create" => (bee_node::identity::create(path)?, "identity_created"),
        "identity-show" => (bee_node::identity::load(path)?, "identity_info"),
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

pub(super) fn arguments(mode: &str, arguments: &[String]) -> Result<Value> {
    match mode {
        "ticket-issue" => issue_arguments(arguments),
        "network-profile" => network_profile(arguments),
        _ => Err(bad_arguments()),
    }
}
