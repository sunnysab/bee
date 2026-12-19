//! Private libtest phases for the separately authorized loopback recovery drill.
//! The ordinary invocation checks protocol boundaries only; it performs no recovery drill.
use super::*;
use bee_core::RpcFailure;
use bee_core::{
    management::{
        ALLOCATE_ADDRESSES, Access, AddressClaimKind, DhtMode, Effect, GrantCapability,
        PUBLISH_SERVICES, PoolKind, PutAclRule, ReserveAddress, Scope, SetConnectivityPolicy,
        SetIpPool, principal_id,
    },
    service::registry::{Definition, Delegate, Instance, service_id},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    cell::Cell,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Component,
    time::{SystemTime, UNIX_EPOCH},
};

type PhaseResult<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const PREFIX: &str = "BEE_REJOIN_EVENT ";
const METADATA_LIMIT: usize = 64 * 1024;
const CASES: [Case; 4] = [
    Case::StaleS0,
    Case::MissingIpam,
    Case::CorruptManagement,
    Case::Mixed,
];

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "INVALID_REJOIN_RECOVERY_PROTOCOL",
    )
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Case {
    StaleS0,
    MissingIpam,
    CorruptManagement,
    Mixed,
}
impl Case {
    fn name(self) -> &'static str {
        match self {
            Self::StaleS0 => "stale_s0",
            Self::MissingIpam => "missing_ipam",
            Self::CorruptManagement => "corrupt_management",
            Self::Mixed => "mixed",
        }
    }
    fn verdict(self) -> &'static str {
        match self {
            Self::StaleS0 => "stale",
            Self::MissingIpam => "missing_ipam",
            Self::CorruptManagement => "corrupt_management",
            Self::Mixed => "mixed_manifest_rejected",
        }
    }
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Role {
    Producer,
    Case,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Namespaces {
    user: u64,
    net: u64,
    mnt: u64,
}
impl Namespaces {
    fn current() -> io::Result<Self> {
        fn inode(name: &str) -> io::Result<u64> {
            Ok(fs::metadata(format!("/proc/self/ns/{name}"))?.ino())
        }
        Ok(Self {
            user: inode("user")?,
            net: inode("net")?,
            mnt: inode("mnt")?,
        })
    }
    fn host() -> io::Result<Self> {
        fn anchor(name: &str) -> io::Result<u64> {
            let value = std::env::var(name).map_err(|_| invalid())?;
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(invalid());
            }
            value
                .parse::<u64>()
                .ok()
                .filter(|inode| *inode != 0)
                .ok_or_else(invalid)
        }
        Ok(Self {
            user: anchor("BEE_RECOVERY_HOST_USERNS")?,
            net: anchor("BEE_RECOVERY_HOST_NETNS")?,
            mnt: anchor("BEE_RECOVERY_HOST_MNTNS")?,
        })
    }
    fn isolated_from(&self, host: &Self) -> bool {
        self.user != host.user && self.net != host.net && self.mnt != host.mnt
    }
    fn matches(&self, parent: &Self, role: Role) -> bool {
        self.user == parent.user
            && self.net == parent.net
            && (self.mnt == parent.mnt) == (role == Role::Producer)
    }
}

// Serde normally treats a missing Option field as None. These wire fields must
// be present even for a producer, which sends explicit JSON nulls.
fn required_nullable<'de, D, T>(deserializer: D) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(deserializer)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Job {
    role: Role,
    private: PathBuf,
    #[serde(deserialize_with = "required_nullable")]
    case: Option<Case>,
    parent_ns: Namespaces,
    work_end_ns: u64,
    cleanup_end_ns: u64,
    #[serde(deserialize_with = "required_nullable")]
    case_end_ns: Option<u64>,
}
impl Job {
    fn validate_shape(&self) -> io::Result<()> {
        if (self.role == Role::Producer) != self.case.is_none()
            || (self.role == Role::Producer) != self.case_end_ns.is_none()
            || self.work_end_ns >= self.cleanup_end_ns
            || self.cleanup_end_ns - self.work_end_ns > 15_000_000_000
            || self.case_end_ns.is_some_and(|end| end > self.work_end_ns)
        {
            return Err(invalid());
        }
        private_shape(&self.private)?;
        Ok(())
    }
    fn deadline(&self) -> u64 {
        self.case_end_ns.unwrap_or(self.work_end_ns)
    }
    fn check(&self) -> io::Result<()> {
        self.validate_shape()?;
        check_before(monotonic_ns()?, self.deadline())
    }
    fn exchange(&self, case: Case) -> PathBuf {
        self.private.join("exchange").join(case.name())
    }
}

fn check_before(now: u64, deadline: u64) -> io::Result<()> {
    if now >= deadline {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "REJOIN_RECOVERY_DEADLINE",
        ))
    } else {
        Ok(())
    }
}

fn monotonic_ns() -> io::Result<u64> {
    let mut value = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: value is writable for one timespec; CLOCK_MONOTONIC takes no other pointers.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut value) } != 0 {
        return Err(io::Error::last_os_error());
    }
    u64::try_from(value.tv_sec)
        .ok()
        .and_then(|seconds| seconds.checked_mul(1_000_000_000))
        .and_then(|seconds| u64::try_from(value.tv_nsec).ok()?.checked_add(seconds))
        .ok_or_else(invalid)
}

struct Clock {
    started: Instant,
    last: Cell<std::time::Duration>,
}
impl Clock {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            last: Cell::new(std::time::Duration::ZERO),
        }
    }
    fn wall(&self) -> PhaseResult<u64> {
        let value = SystemTime::now().duration_since(UNIX_EPOCH)?;
        if value < self.last.get() {
            return Err(io::Error::other("REJOIN_RECOVERY_WALL_ROLLBACK").into());
        }
        self.last.set(value);
        Ok(value.as_secs())
    }
    fn now(&self) -> PhaseResult<u64> {
        Ok(self.started.elapsed().as_millis().try_into()?)
    }
}

fn isolated_mapping(bytes: &[u8], effective_uid: u32) -> io::Result<()> {
    let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
    let fields = text
        .split_whitespace()
        .map(str::parse::<u64>)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    // The external coordinator uses one map-root-user mapping, never the initial full map.
    if effective_uid != 0 || fields.len() != 3 || fields[0] != 0 || fields[2] != 1 {
        return Err(invalid());
    }
    Ok(())
}

fn uid() -> u32 {
    // SAFETY: geteuid has no arguments or pointer outputs.
    unsafe { libc::geteuid() }
}

fn ancestors(path: &Path) -> io::Result<()> {
    if !path.is_absolute()
        || path
            .as_os_str()
            .as_encoded_bytes()
            .split(|byte| *byte == b'/')
            .any(|part| part == b"." || part == b"..")
    {
        return Err(invalid());
    }
    let root_uid = fs::symlink_metadata("/")?.uid();
    // Inspect only named ancestors, never enumerate their contents.
    for ancestor in path.ancestors() {
        let metadata = fs::symlink_metadata(ancestor)?;
        if !metadata.is_dir()
            || ![root_uid, uid()].contains(&metadata.uid())
            || metadata.mode() & 0o022 != 0
        {
            return Err(invalid());
        }
    }
    Ok(())
}

fn directory(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.uid() != uid() || metadata.mode() & 0o7777 != 0o700 {
        return Err(invalid());
    }
    Ok(())
}

fn private_shape(path: &Path) -> io::Result<()> {
    let repository = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or_else(invalid)?;
    let base = repository.join(".artifacts/rejoin-recovery-qa");
    let relative = path.strip_prefix(&base).map_err(|_| invalid())?;
    let parts: Vec<_> = relative.components().collect();
    if parts.len() != 2
        || !matches!(parts[0], Component::Normal(_))
        || parts[1] != Component::Normal("private".as_ref())
    {
        return Err(invalid());
    }
    let run = parts[0].as_os_str().to_str().ok_or_else(invalid)?;
    if run.is_empty()
        || run.len() > 80
        || !run
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        || !run
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
    {
        return Err(invalid());
    }
    Ok(())
}

fn private_directory(path: &Path) -> io::Result<()> {
    private_shape(path)?;
    ancestors(path)?;
    directory(path)?;
    directory(path.parent().ok_or_else(invalid)?)?;
    let base = path.parent().and_then(Path::parent).ok_or_else(invalid)?;
    for owned in [
        base,
        base.parent().ok_or_else(invalid)?,
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .ok_or_else(invalid)?,
    ] {
        if fs::symlink_metadata(owned)?.uid() != uid() {
            return Err(invalid());
        }
    }
    Ok(())
}

fn job_location(path: &Path) -> io::Result<(PathBuf, Option<Case>)> {
    if path.file_name() == Some("producer-job.json".as_ref()) {
        let private = path.parent().ok_or_else(invalid)?.to_path_buf();
        private_shape(&private)?;
        return Ok((private, None));
    }
    if path.file_name() != Some("job.json".as_ref()) {
        return Err(invalid());
    }
    let case_dir = path.parent().ok_or_else(invalid)?;
    let case = CASES
        .into_iter()
        .find(|case| case_dir.file_name() == Some(case.name().as_ref()))
        .ok_or_else(invalid)?;
    let cases = case_dir.parent().ok_or_else(invalid)?;
    if cases.file_name() != Some("cases".as_ref()) {
        return Err(invalid());
    }
    let private = cases.parent().ok_or_else(invalid)?.to_path_buf();
    private_shape(&private)?;
    Ok((private, Some(case)))
}

fn decode_object<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> PhaseResult<T> {
    // Serde can also decode structs from positional arrays; the wire requires objects.
    if bytes.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err(invalid().into());
    }
    Ok(serde_json::from_slice(bytes)?)
}

fn decode_job(bytes: &[u8]) -> PhaseResult<Job> {
    let job: Job = decode_object(bytes)?;
    job.validate_shape()?;
    Ok(job)
}

pub(super) fn retained_destination(path: &Path) -> io::Result<()> {
    if path.file_name() != Some("fixture".as_ref()) {
        return Err(invalid());
    }
    private_directory(path.parent().ok_or_else(invalid)?)?;
    absent(path)
}

fn absent(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(invalid()),
    }
}

fn read_protected(path: &Path, maximum: usize) -> io::Result<Vec<u8>> {
    ancestors(path.parent().ok_or_else(invalid)?)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != uid()
        || metadata.nlink() != 1
        || metadata.mode() & 0o7777 != 0o600
        || metadata.len() > maximum as u64
    {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(maximum as u64 + 1)
        .read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    if bytes.len() as u64 != metadata.len()
        || bytes.len() > maximum
        || metadata.dev() != after.dev()
        || metadata.ino() != after.ino()
        || metadata.len() != after.len()
        || metadata.mtime() != after.mtime()
        || metadata.mtime_nsec() != after.mtime_nsec()
        || metadata.ctime() != after.ctime()
        || metadata.ctime_nsec() != after.ctime_nsec()
        || after.nlink() != 1
        || after.uid() != metadata.uid()
        || after.mode() != metadata.mode()
    {
        return Err(invalid());
    }
    Ok(bytes)
}

fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    ancestors(path.parent().ok_or_else(invalid)?)?;
    directory(path.parent().ok_or_else(invalid)?)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    File::open(path.parent().ok_or_else(invalid)?)?.sync_all()
}

fn write_json(path: &Path, value: &impl Serialize) -> PhaseResult<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > METADATA_LIMIT {
        return Err(invalid().into());
    }
    write_new(path, &bytes)?;
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn event(
    job: &Job,
    clock: &Clock,
    name: &str,
    case: Option<Case>,
    fields: Value,
) -> PhaseResult<()> {
    job.check()?;
    clock.wall()?;
    let mut value = fields.as_object().ok_or_else(invalid)?.clone();
    value.insert("event".into(), json!(name));
    value.insert("case".into(), json!(case));
    let encoded = serde_json::to_vec(&value)?;
    if encoded.len() > METADATA_LIMIT - PREFIX.len() - 2 {
        return Err(invalid().into());
    }
    let mut stdout = io::stdout().lock();
    stdout.write_all(b"\n")?;
    stdout.write_all(PREFIX.as_bytes())?;
    stdout.write_all(&encoded)?;
    stdout.write_all(b"\n")?;
    stdout.flush()?;
    clock.wall()?;
    job.check()?;
    Ok(())
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    // Empty struct variants enforce deny_unknown_fields, unlike unit variants.
    Advance {},
    Frozen {},
    Issue { case: Case },
    CaseDone { case: Case },
    BundleReady {},
    Stop {},
}

fn command(job: &Job) -> PhaseResult<Command> {
    let mut line = Vec::new();
    loop {
        job.check()?;
        let remaining = job
            .deadline()
            .checked_sub(monotonic_ns()?)
            .ok_or_else(invalid)?;
        let milliseconds = remaining.div_ceil(1_000_000).min(1000) as i32;
        let mut descriptor = libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: descriptor is a writable single pollfd, valid for the duration of poll.
        let ready = unsafe { libc::poll(&mut descriptor, 1, milliseconds) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error.into());
        }
        if ready == 0 {
            continue;
        }
        let mut byte = [0u8];
        // SAFETY: byte is writable for one byte. Read directly from the polled descriptor;
        // a buffered Stdin read could prefetch bytes and make the next poll wait indefinitely.
        let read = unsafe { libc::read(libc::STDIN_FILENO, byte.as_mut_ptr().cast(), 1) };
        if read < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error.into());
        }
        if read != 1 {
            return Err(invalid().into());
        }
        if byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
        if line.len() > METADATA_LIMIT {
            return Err(invalid().into());
        }
    }
    job.check()?;
    decode_object(&line)
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Head {
    height: u64,
    id: [u8; 32],
    digest: [u8; 32],
}
impl Head {
    fn state(state: &State) -> Result<Self> {
        Ok(Self {
            height: state.head().0,
            id: *state.head().1.as_bytes(),
            digest: state.digest()?,
        })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PublicContext {
    network: [u8; 6],
    governance_public: [u8; 32],
    epoch: u64,
    realm: [u8; 16],
    old_node: [u8; 32],
    authorities: Vec<[u8; 32]>,
}
impl PublicContext {
    fn from_context(context: &Context) -> Self {
        Self {
            network: context.network,
            governance_public: context.governance_public,
            epoch: context.epoch,
            realm: *context.realm.as_bytes(),
            old_node: context.old_node,
            authorities: context.authorities.clone(),
        }
    }
    fn context(&self) -> Context {
        Context {
            network: self.network,
            governance_public: self.governance_public,
            epoch: self.epoch,
            realm: self.realm.try_into().unwrap(),
            old_node: self.old_node,
            authorities: self.authorities.clone(),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Facts {
    context: PublicContext,
    old_public: [u8; 32],
    service: [u8; 16],
    namespace: [u8; 16],
    pool: [u8; 16],
    rule: [u8; 16],
    publish_op: [u8; 32],
    allocate_op: [u8; 32],
    s0_head: Head,
    s1_head: Head,
}
impl Facts {
    fn definition(&self) -> Definition {
        Definition {
            service: self.service,
            namespace: self.namespace,
            virtual_port: 443,
            delegates: vec![Delegate {
                node: self.context.old_node,
                port: 8080,
            }],
        }
    }
    fn validate(&self) -> Result<()> {
        self.context.context().validate()?;
        if node_id(&self.old_public) != self.context.old_node
            || self.old_public == self.context.governance_public
            || self.context.authorities != vec![self.context.governance_public]
            || self.service != service_id(self.context.network, &self.old_public, &self.namespace)
            || self.s0_head.height.checked_add(1) != Some(self.s1_head.height)
            || self.s1_head.id == self.s0_head.id
            || self.s1_head.digest == self.s0_head.digest
        {
            return Err(Error::Invalid("INVALID_REJOIN_RECOVERY_FACTS"));
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Issued {
    case: Case,
    request_sha256: String,
    bundle_sha256: String,
    bundle_bytes: usize,
    new_public: [u8; 32],
    new_node: [u8; 32],
    head: Head,
    old_was_valid: bool,
    wall: u64,
}

fn inspect_old(mut node: Node, facts: &Facts, clock: &Clock, publish: bool) -> PhaseResult<Head> {
    // Keep all fallible observations inside the result, then attempt both writer shutdowns.
    let (observed, service_closed, management_closed) = crate::runtime::handle().block_on(async {
        let observed: PhaseResult<_> = async {
            let ids = if publish {
                let wall = clock.wall()?;
                let definition = node
                    .publish_service_definition(facts.definition(), wall + 600, wall, clock.now()?)
                    .await?;
                let instance = node
                    .publish_service_instance(
                        Instance {
                            service: facts.service,
                            id: [0x55; 16],
                            definition,
                            target: facts.context.old_node,
                            target_port: 8080,
                            weight: 1,
                        },
                        clock.wall()?,
                        clock.now()?,
                    )
                    .await?;
                Some((definition, instance))
            } else {
                None
            };
            Ok((
                node.id(),
                node.management_ready(),
                node.authorized_config()?.clone(),
                node.service_record_count()?,
                node.service_candidates(facts.service, clock.wall()?, clock.now()?)?,
                ids,
            ))
        }
        .await;
        let service_closed = node.shutdown_service().await;
        let management_closed = node.shutdown_management().await;
        (observed, service_closed, management_closed)
    });
    drop(node);
    service_closed?;
    management_closed?;
    let (owner, ready, state, count, candidates, ids) = observed?;
    assert_eq!(owner, facts.context.old_node);
    assert!(ready);
    assert_eq!(count, 2);
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].target, owner);
    assert_eq!(candidates[0].port, 8080);
    if let Some((definition, instance)) = ids {
        assert_eq!(candidates[0].definition, definition);
        assert_eq!(candidates[0].instance, instance);
    }
    assert!(state.member(&owner, clock.wall()?).is_some());
    assert_eq!(
        state.acl(&owner, &facts.service.try_into().unwrap(), clock.wall()?),
        Access::Allow
    );
    assert_eq!(state.claims().len(), 1);
    assert_eq!(state.claims()[0].node, owner);
    Ok(Head::state(&state)?)
}

fn producer(job: &Job, clock: &Clock) -> PhaseResult<()> {
    job.check()?;
    let old_identity = Identity::generate()?;
    let f = Fixture::retained_at(
        job.private.join("fixture"),
        old_identity.id(),
        clock.wall()?,
    );
    assert_ne!(f.root.id(), old_identity.id());
    let namespace = [0x51; 16];
    let service = service_id(f.context.network, &old_identity.public(), &namespace);
    let pool = bee_core::management::PoolId::new([0x52; 16]).unwrap();
    let rule = [0x53; 16];
    let publish_op = f.commit_at(
        Action::GrantCapability(GrantCapability {
            subject: principal_id(&old_identity.public()),
            mask: PUBLISH_SERVICES,
            scope: Scope::Resource(service.try_into().unwrap()),
            not_before: clock.wall()?,
            expires: u64::MAX,
        }),
        clock.wall()?,
    );
    job.check()?;
    let allocate_op = f.commit_at(
        Action::GrantCapability(GrantCapability {
            subject: principal_id(&old_identity.public()),
            mask: ALLOCATE_ADDRESSES,
            scope: Scope::Resource(pool.resource()),
            not_before: clock.wall()?,
            expires: u64::MAX,
        }),
        clock.wall()?,
    );
    f.commit_at(
        Action::PutAclRule(PutAclRule {
            rule: rule.try_into().unwrap(),
            subject: old_identity.id(),
            resource: service.try_into().unwrap(),
            effect: Effect::Allow,
            valid_until: u64::MAX,
        }),
        clock.wall()?,
    );
    job.check()?;
    f.commit_at(
        Action::SetIpPool(SetIpPool {
            pool,
            realm: f.context.realm,
            address: "10.42.0.0".parse()?,
            prefix_len: 24,
            kind: PoolKind::Member,
            lease_secs: 3600,
        }),
        clock.wall()?,
    );
    f.commit_at(
        Action::ReserveAddress(ReserveAddress {
            claim: bee_core::management::AddressClaimId::new([0x54; 32]).unwrap(),
            realm: f.context.realm,
            pool,
            node: old_identity.id(),
            address: "10.42.0.7".parse()?,
            kind: AddressClaimKind::Static,
            generation: 1,
            valid_until: u64::MAX,
        }),
        clock.wall()?,
    );
    job.check()?;
    let old = initialize_old_at(&f, &old_identity, clock.wall()?);
    let old_public = old_identity.public();
    drop(old_identity);
    let initial = Head::state(&f.state())?;
    let mut facts = Facts {
        context: PublicContext::from_context(&f.context),
        old_public,
        service,
        namespace,
        pool: *pool.as_bytes(),
        rule,
        publish_op: *publish_op.as_bytes(),
        allocate_op: *allocate_op.as_bytes(),
        s0_head: initial.clone(),
        s1_head: initial,
    };
    let node = load_at(old, clock.wall()?, clock.now()?)?;
    facts.s0_head = inspect_old(node, &facts, clock, true)?;
    assert_eq!(facts.s0_head, facts.s1_head);
    assert_eq!(
        &fs::read(f.dir.join("old/member.sequence"))?[..6],
        b"SEQJ\0\x02"
    );
    let s0 = old_fingerprint(&f.dir.join("old"));
    let root_metadata = fs::symlink_metadata(f.dir.join("root.state"))?;
    let old_management = &s0[Path::new("management.state")];
    assert_ne!(
        (root_metadata.dev(), root_metadata.ino()),
        (old_management.device, old_management.inode),
    );
    event(
        job,
        clock,
        "old_s0_closed",
        None,
        json!({"head": facts.s0_head, "service_count": 2}),
    )?;
    if !matches!(command(job)?, Command::Advance {}) {
        return Err(invalid().into());
    }
    assert_eq!(old_fingerprint(&f.dir.join("old")), s0);
    f.commit_at(
        Action::SetConnectivityPolicy(SetConnectivityPolicy {
            node: f.context.old_node,
            mapping_allow: false,
            dht_allow: DhtMode::Off,
        }),
        clock.wall()?,
    );
    job.check()?;
    let current = f.state();
    let mut store = management::Store::open(
        &f.dir.join("old/management.state"),
        f.context.network,
        f.context.old_node,
        f.context.governance_public,
        f.context.epoch,
        false,
    )?;
    store.commit(current.clone())?;
    drop(store);
    let node = load_at(
        existing_published(&f, &f.dir.join("old"), f.context.old_node),
        clock.wall()?,
        clock.now()?,
    )?;
    facts.s1_head = inspect_old(node, &facts, clock, false)?;
    assert_eq!(facts.s1_head, Head::state(&current)?);
    facts.validate()?;
    write_json(&f.dir.join("facts.json"), &facts)?;
    let frozen = old_fingerprint(&f.dir.join("old"));
    event(
        job,
        clock,
        "old_s1_closed",
        None,
        json!({"head": facts.s1_head}),
    )?;
    if !matches!(command(job)?, Command::Frozen {}) {
        return Err(invalid().into());
    }
    assert_eq!(old_fingerprint(&f.dir.join("old")), frozen);
    let root_path = f.dir.join("root.state");
    let mut root_hash = hash(&read_protected(&root_path, 17 * 1024 * 1024)?);
    event(job, clock, "serving", None, json!({}))?;
    for case in CASES {
        if !matches!(command(job)?, Command::Issue { case: requested } if requested == case) {
            return Err(invalid().into());
        }
        assert_eq!(
            hash(&read_protected(&root_path, 17 * 1024 * 1024)?),
            root_hash
        );
        assert_eq!(old_fingerprint(&f.dir.join("old")), frozen);
        let exchange = job.exchange(case);
        directory(&exchange)?;
        let bytes = read_protected(&exchange.join("request.bin"), REQUEST_LEN)?;
        let request = Request::decode(&bytes)?;
        let before = f.state();
        let new_node = node_id(&request.new_public);
        assert!(!before.has_member_history(&new_node));
        assert_ne!(new_node, f.root.id());
        let wall = clock.wall()?;
        let old_was_valid = before.member(&f.context.old_node, wall).is_some();
        let ticket = Ticket::sign(
            TicketClaims {
                network: f.context.network,
                subject: request.new_public,
                revision: 1,
                not_before: wall,
                expires: wall + 3600,
                relay: true,
                data: true,
                revoked: false,
            },
            &f.root,
        )?;
        job.check()?;
        let bundle = issue(&bytes, ticket, f.config(), &f.root, wall)?;
        clock.wall()?;
        job.check()?;
        let state = f.state();
        assert_eq!(
            state.head().0,
            before.head().0 + 1 + u64::from(old_was_valid)
        );
        assert_eq!(old_was_valid, case == Case::StaleS0);
        let proof = Proof::decode(&bundle[6..6 + PROOF_LEN], f.root.public())?;
        assert_eq!(state.head(), proof.head);
        assert_eq!(state.digest()?, proof.digest);
        assert!(bundle.len() <= MAX_BUNDLE);
        let issued = Issued {
            case,
            request_sha256: hex(&hash(&bytes)),
            bundle_sha256: hex(&hash(&bundle)),
            bundle_bytes: bundle.len(),
            new_public: request.new_public,
            new_node,
            head: Head::state(&state)?,
            old_was_valid,
            wall,
        };
        write_new(&exchange.join("bundle.bin"), &bundle)?;
        write_json(&exchange.join("issued.json"), &issued)?;
        root_hash = hash(&read_protected(&root_path, 17 * 1024 * 1024)?);
        event(
            job,
            clock,
            "issued",
            Some(case),
            json!({"head": issued.head,
            "new_node": new_node, "bundle_sha256": issued.bundle_sha256}),
        )?;
        if !matches!(command(job)?, Command::CaseDone { case: finished } if finished == case) {
            return Err(invalid().into());
        }
        assert_eq!(
            hash(&read_protected(&root_path, 17 * 1024 * 1024)?),
            root_hash
        );
        assert_eq!(old_fingerprint(&f.dir.join("old")), frozen);
        event(job, clock, "case_accepted", Some(case), json!({}))?;
    }
    if !matches!(command(job)?, Command::Stop {}) {
        return Err(invalid().into());
    }
    assert_eq!(old_fingerprint(&f.dir.join("old")), frozen);
    assert_eq!(
        hash(&read_protected(&root_path, 17 * 1024 * 1024)?),
        root_hash
    );
    clock.wall()?;
    event(job, clock, "stopped", None, json!({}))?;
    drop(f);
    Ok(())
}

fn verify_new(
    mut node: Node,
    facts: &Facts,
    proof: &Proof,
    new_id: NodeId,
    clock: &Clock,
) -> PhaseResult<()> {
    let (observed, service_closed, management_closed) = crate::runtime::handle().block_on(async {
        let observed: PhaseResult<_> = async {
            let state = node.authorized_config()?.clone();
            let initial_count = node.service_record_count()?;
            let wall = clock.wall()?;
            let publication = node
                .publish_service_definition(facts.definition(), wall + 600, wall, clock.now()?)
                .await;
            Ok((
                node.id(),
                node.management_ready(),
                state,
                initial_count,
                publication,
                node.service_record_count()?,
                node.service_candidates(facts.service, clock.wall()?, clock.now()?)?,
                node.address_view(),
                [
                    node.business_ip(new_id, false, clock.wall()?),
                    node.business_ip(new_id, true, clock.wall()?),
                ],
                node.service_resources(),
            ))
        }
        .await;
        let service_closed = node.shutdown_service().await;
        let management_closed = node.shutdown_management().await;
        (observed, service_closed, management_closed)
    });
    drop(node);
    service_closed?;
    management_closed?;
    let (
        owner,
        ready,
        state,
        initial_count,
        publication,
        count,
        candidates,
        addresses,
        own,
        resources,
    ) = observed?;
    let wall = clock.wall()?;
    assert_eq!(owner, new_id);
    assert!(ready);
    assert_eq!(state.head(), proof.head);
    assert_eq!(state.digest()?, proof.digest);
    assert!(state.member(&facts.context.old_node, wall).is_none());
    assert!(state.has_member_history(&facts.context.old_node));
    assert!(state.member(&new_id, wall).is_some());
    assert_eq!(state.rules().len(), 1);
    let rule = state
        .rule(&facts.rule.try_into().unwrap())
        .ok_or_else(invalid)?;
    assert_eq!(rule.subject, facts.context.old_node);
    assert_eq!(rule.resource.as_bytes(), &facts.service);
    assert_eq!(rule.effect, Effect::Allow);
    assert_eq!(rule.valid_until, u64::MAX);
    assert_eq!(
        state.acl(
            &facts.context.old_node,
            &facts.service.try_into().unwrap(),
            wall
        ),
        Access::Allow
    );
    assert_eq!(
        state.acl(&new_id, &facts.service.try_into().unwrap(), wall),
        Access::Absent
    );
    let old_principal = principal_id(&facts.old_public);
    let new_principal = principal_id(&proof.request.new_public);
    for (op, mask, scope) in [
        (
            facts.publish_op,
            PUBLISH_SERVICES,
            Scope::Resource(facts.service.try_into().unwrap()),
        ),
        (
            facts.allocate_op,
            ALLOCATE_ADDRESSES,
            Scope::Resource(facts.pool.try_into().unwrap()),
        ),
    ] {
        let grant = state
            .capability(&bee_core::management::OpId::from_bytes(op), wall)
            .ok_or_else(invalid)?;
        assert_eq!(grant.subject, old_principal);
        assert_eq!(grant.mask, mask);
        assert_eq!(grant.scope, scope);
        assert_eq!(grant.expires, u64::MAX);
        assert!(state.permits(old_principal, mask, scope, wall));
        assert!(!state.permits(new_principal, mask, scope, wall));
        assert_eq!(state.capability_for(new_principal, mask, scope, wall), None);
    }
    let pools = state.pools();
    assert_eq!(pools.len(), 1);
    let pool = &pools[0];
    assert_eq!(pool.pool.as_bytes(), &facts.pool);
    assert_eq!(pool.realm.as_bytes(), &facts.context.realm);
    assert_eq!(pool.address.to_string(), "10.42.0.0");
    assert_eq!(pool.prefix_len, 24);
    assert_eq!(pool.kind, PoolKind::Member);
    assert_eq!(pool.lease_secs, 3600);
    let claims = state.claims();
    assert_eq!(claims.len(), 1);
    let claim = &claims[0];
    assert_eq!(claim.node, facts.context.old_node);
    assert_ne!(claim.node, new_id);
    assert_eq!(claim.claim.as_bytes(), &[0x54; 32]);
    assert_eq!(claim.pool.as_bytes(), &facts.pool);
    assert_eq!(claim.realm.as_bytes(), &facts.context.realm);
    assert_eq!(claim.address.to_string(), "10.42.0.7");
    assert_eq!(claim.kind, AddressClaimKind::Static);
    assert_eq!(claim.generation, 1);
    assert_eq!(claim.valid_until, u64::MAX);
    assert!(addresses.ok_or_else(invalid)?.entries.is_empty());
    assert!(own.iter().all(Option::is_none));
    assert_eq!(initial_count, 0);
    assert_eq!(count, 0);
    assert!(matches!(
        publication,
        Err(Error::Rpc(RpcFailure::ManagementServiceUnauthorized))
    ));
    assert!(candidates.is_empty());
    let resources = resources.ok_or_else(invalid)?;
    assert!(resources.healthy);
    assert!(!resources.unavailable);
    assert!(!resources.pending);
    Ok(())
}

fn case_worker(job: &Job, clock: &Clock) -> PhaseResult<()> {
    job.check()?;
    let case = job.case.ok_or_else(invalid)?;
    let fixture = job.private.join("fixture");
    directory(&fixture)?;
    let facts: Facts = serde_json::from_slice(&read_protected(
        &fixture.join("facts.json"),
        METADATA_LIMIT,
    )?)?;
    facts.validate()?;
    let context = facts.context.context();
    let old = fixture.join("old");
    directory(&old)?;
    let observed_head = match case {
        Case::StaleS0 => {
            let node = load_at(
                existing_context_published(&context, &old, context.old_node),
                clock.wall()?,
                clock.now()?,
            )?;
            let head = inspect_old(node, &facts, clock, false)?;
            assert_eq!(head, facts.s0_head);
            assert_ne!(head, facts.s1_head);
            Some(head)
        }
        Case::MissingIpam | Case::CorruptManagement => {
            let expected: fn(&Error) -> bool = if case == Case::MissingIpam {
                |error| matches!(error, Error::Store(bee_core::StoreError::IpamStateRequired))
            } else {
                |error| {
                    matches!(
                        error,
                        Error::Store(bee_core::StoreError::ManagementRecoveryRequired)
                    )
                }
            };
            let outcome = load_at(
                existing_context_published(&context, &old, context.old_node),
                clock.wall()?,
                clock.now()?,
            );
            match outcome {
                Err(ref error) if expected(error) => {}
                Err(_) => return Err(io::Error::other("UNEXPECTED_OLD_LOAD_ERROR").into()),
                Ok(mut node) => {
                    let (service_closed, management_closed) =
                        crate::runtime::handle().block_on(async {
                            let service_closed = node.shutdown_service().await;
                            let management_closed = node.shutdown_management().await;
                            (service_closed, management_closed)
                        });
                    drop(node);
                    service_closed?;
                    management_closed?;
                    return Err(io::Error::other("OLD_LOAD_UNEXPECTEDLY_SUCCEEDED").into());
                }
            }
            if case == Case::MissingIpam {
                absent(&old.join("management.state.ipam"))?;
            }
            None
        }
        // The external controller rejects the mixed manifest before starting this fresh worker.
        // It still starts this worker, but this branch never opens the old Node.
        Case::Mixed => None,
    };
    clock.wall()?;
    job.check()?;
    let observed_error = match case {
        Case::MissingIpam => Some("IPAM_STATE_REQUIRED"),
        Case::CorruptManagement => Some("MANAGEMENT_STATE_RECOVERY_REQUIRED"),
        _ => None,
    };
    event(
        job,
        clock,
        "old_checked",
        Some(case),
        json!({"verdict": case.verdict(),
        "old_runtime_started": case == Case::StaleS0,
        "observed_error": observed_error, "head": observed_head}),
    )?;
    let root_path = fixture.join("root.state");
    let root_before_issue = hash(&read_protected(&root_path, 17 * 1024 * 1024)?);
    let session = Session::begin(context)?;
    let new_id = session.node_id_for_test();
    assert_ne!(new_id, facts.context.old_node);
    assert_ne!(new_id, node_id(&facts.context.governance_public));
    let request_hash = hex(&hash(session.request()));
    let exchange = job.exchange(case);
    directory(&exchange)?;
    write_new(&exchange.join("request.bin"), session.request())?;
    assert_eq!(
        hash(&read_protected(&root_path, 17 * 1024 * 1024)?),
        root_before_issue
    );
    event(
        job,
        clock,
        "request_ready",
        Some(case),
        json!({"request_sha256": request_hash, "new_node": new_id}),
    )?;
    if !matches!(command(job)?, Command::BundleReady {}) {
        return Err(invalid().into());
    }
    let root_issued = hash(&read_protected(&root_path, 17 * 1024 * 1024)?);
    let issued: Issued = serde_json::from_slice(&read_protected(
        &exchange.join("issued.json"),
        METADATA_LIMIT,
    )?)?;
    let bundle = read_protected(&exchange.join("bundle.bin"), MAX_BUNDLE)?;
    assert_eq!(issued.case, case);
    assert_eq!(issued.request_sha256, request_hash);
    assert_eq!(issued.new_node, new_id);
    assert_eq!(issued.new_public, session.public_for_test());
    assert_eq!(issued.bundle_bytes, bundle.len());
    assert_eq!(issued.bundle_sha256, hex(&hash(&bundle)));
    assert_eq!(issued.old_was_valid, case == Case::StaleS0);
    assert_ne!(root_before_issue, root_issued);
    if bundle.len() < BUNDLE_PREFIX {
        return Err(invalid().into());
    }
    let proof = Proof::decode(&bundle[6..6 + PROOF_LEN], facts.context.governance_public)?;
    assert_eq!(issued.head.height, proof.head.0);
    assert_eq!(&issued.head.id, proof.head.1.as_bytes());
    assert_eq!(issued.head.digest, proof.digest);
    assert_eq!(issued.wall, proof.issued);
    let target = job.private.join("new").join(case.name());
    directory(target.parent().ok_or_else(invalid)?)?;
    absent(&target)?;
    let published = session.complete(&bundle, clock.wall()?, &target)?;
    clock.wall()?;
    job.check()?;
    assert!(!published.management.initialize);
    assert_eq!(published.state_dir, target);
    assert_eq!(published.owner, new_id);
    let node = load_at(published, clock.wall()?, clock.now()?)?;
    verify_new(node, &facts, &proof, new_id, clock)?;
    job.check()?;
    assert_eq!(
        hash(&read_protected(&root_path, 17 * 1024 * 1024)?),
        root_issued
    );
    if case == Case::MissingIpam {
        absent(&old.join("management.state.ipam"))?;
    }
    let result = json!({"case": case, "head": issued.head, "new_node": new_id,
        "experiment_executed": true, "old_verdict": case.verdict()});
    write_json(
        &job.private
            .join("cases")
            .join(case.name())
            .join("worker-result.json"),
        &result,
    )?;
    event(
        job,
        clock,
        "case_done",
        Some(case),
        json!({"head": issued.head, "new_node": new_id,
        "experiment_executed": true}),
    )?;
    Ok(())
}

fn selfchecks() -> PhaseResult<()> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or_else(invalid)?;
    let private = base.join(".artifacts/rejoin-recovery-qa/check-1/private");
    private_shape(&private)?;
    let producer_path = private.join("producer-job.json");
    assert_eq!(job_location(&producer_path)?.0, private);
    assert_eq!(
        job_location(&private.join("cases/mixed/job.json"))?.1,
        Some(Case::Mixed)
    );
    assert!(job_location(&private.join("other.json")).is_err());
    assert!(job_location(&private.join("cases/unknown/job.json")).is_err());
    for path in [
        PathBuf::from("relative/private"),
        base.join(".artifacts/rejoin-recovery-qa/../private"),
        private.join("extra"),
        base.join(".artifacts/rejoin-recovery-qa/.bad/private"),
    ] {
        assert!(private_shape(&path).is_err());
    }
    let ns = Namespaces {
        user: 1,
        net: 2,
        mnt: 3,
    };
    let child = Namespaces {
        mnt: 4,
        ..ns.clone()
    };
    assert!(ns.matches(&ns, Role::Producer));
    assert!(!ns.matches(&ns, Role::Case));
    assert!(child.matches(&ns, Role::Case));
    assert!(!child.matches(&ns, Role::Producer));
    let host = Namespaces {
        user: 10,
        net: 20,
        mnt: 30,
    };
    assert!(ns.isolated_from(&host));
    assert!(!ns.isolated_from(&Namespaces {
        user: 1,
        ..host.clone()
    }));
    assert!(!ns.isolated_from(&Namespaces {
        net: 2,
        ..host.clone()
    }));
    assert!(!ns.isolated_from(&Namespaces { mnt: 3, ..host }));
    assert!(check_before(99, 100).is_ok());
    assert!(check_before(100, 100).is_err());
    assert!(check_before(101, 100).is_err());
    isolated_mapping(b"         0       1000          1\n", 0)?;
    isolated_mapping(b"0 0 1\n", 0)?;
    for mapping in [
        b"0 0 4294967295\n".as_slice(),
        b"0 1000 2\n",
        b"1 1000 1\n",
        b"0 1000 1\n1 1001 1\n",
        b"",
        b"0 nope 1\n",
    ] {
        assert!(isolated_mapping(mapping, 0).is_err());
    }
    assert!(isolated_mapping(b"0 1000 1\n", 1000).is_err());
    for (wire, expected) in [
        (r#"{"op":"advance"}"#, Command::Advance {}),
        (r#"{"op":"frozen"}"#, Command::Frozen {}),
        (
            r#"{"op":"issue","case":"mixed"}"#,
            Command::Issue { case: Case::Mixed },
        ),
        (
            r#"{"op":"case_done","case":"stale_s0"}"#,
            Command::CaseDone {
                case: Case::StaleS0,
            },
        ),
        (r#"{"op":"bundle_ready"}"#, Command::BundleReady {}),
        (r#"{"op":"stop"}"#, Command::Stop {}),
    ] {
        assert_eq!(decode_object::<Command>(wire.as_bytes())?, expected);
    }
    for value in [
        r#"{"op":"advance","case":"mixed"}"#,
        r#"{"op":"issue","case":"unknown"}"#,
        r#"{"op":"issue"}"#,
        r#"{"op":"bundle_ready","path":"other"}"#,
        r#"{"op":"stop","op":"advance"}"#,
        r#"{"op":0}"#,
        r#"["advance"]"#,
    ] {
        assert!(
            decode_object::<Command>(value.as_bytes()).is_err(),
            "{value}"
        );
    }
    let job = json!({"role":"producer", "private":private, "case":null,
        "parent_ns":ns, "work_end_ns":100, "cleanup_end_ns":115, "case_end_ns":null});
    let parse = |value: &Value| decode_job(&serde_json::to_vec(value)?);
    parse(&job)?;
    for key in ["case", "case_end_ns"] {
        let mut missing = job.clone();
        missing.as_object_mut().ok_or_else(invalid)?.remove(key);
        assert!(parse(&missing).is_err(), "missing {key}");
    }
    let duplicate = format!(r#"{{"role":"producer",{}"#, &job.to_string()[1..]);
    assert!(decode_job(duplicate.as_bytes()).is_err());
    assert!(parse(&json!(["producer", private, null, ns, 100, 115, null])).is_err());
    for (key, value) in [
        ("role", json!("other")),
        ("case", json!("mixed")),
        ("case_end_ns", json!(90)),
        ("work_end_ns", json!(115)),
        ("extra", json!(true)),
    ] {
        let mut changed = job.clone();
        changed[key] = value;
        assert!(parse(&changed).is_err(), "invalid {key}");
    }
    let mut case_job = job;
    case_job["role"] = json!("case");
    case_job["case"] = json!("stale_s0");
    case_job["case_end_ns"] = json!(99);
    parse(&case_job)?;
    case_job["case_end_ns"] = json!(101);
    assert!(parse(&case_job).is_err());
    Ok(())
}

#[test]
fn owned_rejoin_helper() -> PhaseResult<()> {
    let Some(path) = std::env::var_os("BEE_REJOIN_RECOVERY_JOB") else {
        selfchecks()?;
        // This is deliberately not an event accepted by the external experiment reader.
        println!("BEE_REJOIN_SELFCHECK experiment_executed=false");
        return Ok(());
    };
    // Reject the initial user namespace before opening even the caller-selected job file.
    let mut mapping = Vec::new();
    File::open("/proc/self/uid_map")?
        .take(4097)
        .read_to_end(&mut mapping)?;
    if mapping.len() > 4096 {
        return Err(invalid().into());
    }
    isolated_mapping(&mapping, uid())?;
    let namespaces = Namespaces::current()?;
    if !namespaces.isolated_from(&Namespaces::host()?) {
        return Err(invalid().into());
    }
    let path = PathBuf::from(path);
    let (private, case) = job_location(&path)?;
    private_directory(&private)?;
    directory(path.parent().ok_or_else(invalid)?)?;
    let job = decode_job(&read_protected(&path, METADATA_LIMIT)?)?;
    if job.private != private || job.case != case || !namespaces.matches(&job.parent_ns, job.role) {
        return Err(invalid().into());
    }
    let now = monotonic_ns()?;
    if job.work_end_ns.saturating_sub(now) > 165_000_000_000
        || job.cleanup_end_ns.saturating_sub(now) > 180_000_000_000
        || job
            .case_end_ns
            .is_some_and(|end| end.saturating_sub(now) > 20_000_000_000)
    {
        return Err(invalid().into());
    }
    job.check()?;
    let clock = Clock::new();
    match job.role {
        Role::Producer => producer(&job, &clock),
        Role::Case => case_worker(&job, &clock),
    }
}
