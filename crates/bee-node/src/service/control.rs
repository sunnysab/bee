//! 受目录与 socket 权限约束的本地控制；协议状态由成员持有。
use crate::{
    Error, Result,
    management_rpc::{self, Hex},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fs::{File, OpenOptions},
    io,
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::{UnixListener, UnixStream},
    sync::{Semaphore, mpsc, oneshot},
    task::JoinHandle,
    time::{Instant, sleep_until, timeout_at},
};

pub(super) const MAX_INPUT: usize = 64 * 1024;
const ADMIN_PREFIX: usize = 129;
const MAX_CHALLENGE: usize = 512;
const MAX_OUTPUT: usize = 256 * 1024;
const CONNECTIONS: usize = 8;
const DEADLINE: Duration = Duration::from_secs(5);
const WAIT_DEADLINE: Duration = Duration::from_secs(35);
/// 订阅整体上限。等待下一条提交没有单独的阻塞上限，只有这个总期限。
const SUBSCRIPTION: Duration = Duration::from_secs(60);
pub(super) const MAX_WAITERS: usize = 32;
/// 已认证流式订阅的连接配额，与 owner 保留的等待 oneshot 数一致；不占普通 8 槽。
const STREAMS: usize = super::mgmt_api::MAX_STREAMS;

fn is_wait(value: &Value) -> bool {
    value.get("v").and_then(Value::as_u64) == Some(1)
        && value.get("method").and_then(Value::as_str) == Some("management.wait_commit")
}

fn is_subscribe(value: &Value) -> bool {
    value.get("v").and_then(Value::as_u64) == Some(1)
        && value.get("method").and_then(Value::as_str) == Some("events.subscribe")
}

/// 订阅连接的内部编号来源。与配额一样只在进程内使用，不写入任何响应。
static STREAM_SLOT: AtomicU64 = AtomicU64::new(1);

/// 两类准入配额：普通连接（含借用等待提交额度）与已认证流式订阅各一份。
#[derive(Clone)]
struct Limits {
    waits: Arc<Semaphore>,
    streams: Arc<Semaphore>,
}

/// 一条已认证流式订阅的连接事实：配额、对端、首帧字节、管理员身份与内部编号。
/// 只由本进程构造，不从任何请求反序列化。
struct Subscribed {
    stream: UnixStream,
    slot: tokio::sync::OwnedSemaphorePermit,
    bytes: Vec<u8>,
    admin: AdminAccess,
    number: u64,
}

fn invalid(reason: &'static str) -> Error {
    Error::Invalid(reason)
}

fn uid() -> u32 {
    // SAFETY: geteuid has no arguments or side effects.
    unsafe { libc::geteuid() }
}

/// A pinned instance directory is removed only after this process successfully bound its socket.
pub(super) struct RuntimeDirectory {
    parent: File,
    name: CString,
    device: u64,
    inode: u64,
    created: bool,
    bound: bool,
}

impl RuntimeDirectory {
    fn create(base: &Path, name: &str) -> Result<Self> {
        if !bee_local_config::network_registry::valid_instance(name) || base.canonicalize()? != base
        {
            return Err(invalid("UNSAFE_RUNTIME_DIRECTORY"));
        }
        let parent = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(base)?;
        let metadata = parent.metadata()?;
        // SAFETY: geteuid/getegid return the current effective identity without side effects.
        let (user, group) = unsafe { (libc::geteuid(), libc::getegid()) };
        if !metadata.is_dir()
            || metadata.uid() != user
            || metadata.gid() != group
            || metadata.mode() & 0o7777 != 0o755
        {
            return Err(invalid("UNSAFE_RUNTIME_DIRECTORY"));
        }
        let anchored = PathBuf::from(format!("/proc/self/fd/{}", parent.as_raw_fd())).join(name);
        let open_directory = || {
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&anchored)
        };
        // systemd may make the parent read-only while separately exposing its existing
        // RuntimeDirectory as writable. Never attempt mkdir when that directory already exists.
        let (directory, created) = match open_directory() {
            Ok(directory) => (directory, false),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let created = match std::fs::DirBuilder::new().mode(0o755).create(&anchored) {
                    Ok(()) => true,
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => false,
                    Err(error) => return Err(error.into()),
                };
                (open_directory()?, created)
            }
            Err(error) => return Err(error.into()),
        };
        if created {
            directory.set_permissions(std::fs::Permissions::from_mode(0o755))?;
        }
        let metadata = directory.metadata()?;
        if !metadata.is_dir()
            || metadata.uid() != user
            || metadata.gid() != group
            || metadata.mode() & 0o7777 != 0o755
        {
            return Err(invalid("UNSAFE_RUNTIME_DIRECTORY"));
        }
        let current = std::fs::symlink_metadata(&anchored)?;
        if current.dev() != metadata.dev() || current.ino() != metadata.ino() {
            return Err(invalid("CONTROL_DIRECTORY_CHANGED"));
        }
        Ok(Self {
            parent,
            name: CString::new(name).map_err(|_| invalid("UNSAFE_RUNTIME_DIRECTORY"))?,
            device: metadata.dev(),
            inode: metadata.ino(),
            created,
            bound: false,
        })
    }

    pub(super) fn mark_bound(&mut self) {
        self.bound = true;
    }
}

impl Drop for RuntimeDirectory {
    fn drop(&mut self) {
        if !self.bound || !self.created {
            return;
        }
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: the pinned parent and NUL-terminated name are live; fstatat initializes stat on success.
        let status = unsafe {
            libc::fstatat(
                self.parent.as_raw_fd(),
                self.name.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if status == 0 {
            // SAFETY: a successful fstatat initialized the structure.
            let stat = unsafe { stat.assume_init() };
            if stat.st_dev == self.device && stat.st_ino == self.inode {
                // SAFETY: unlinkat removes only the same now-empty directory; nonempty directories are kept.
                unsafe {
                    libc::unlinkat(
                        self.parent.as_raw_fd(),
                        self.name.as_ptr(),
                        libc::AT_REMOVEDIR,
                    );
                }
            }
        }
    }
}

/// Prepare only the standard per-instance runtime path; other daemon paths retain their own lifecycle.
pub(super) fn prepare_runtime_directory(path: &Path) -> Result<Option<RuntimeDirectory>> {
    let Some(parent) = path.parent() else {
        return Ok(None);
    };
    if path.file_name() != Some("member.sock".as_ref())
        || parent.parent() != Some(Path::new("/run/bee"))
    {
        return Ok(None);
    }
    let name = parent
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(invalid("UNSAFE_RUNTIME_DIRECTORY"))?;
    RuntimeDirectory::create(Path::new("/run/bee"), name).map(Some)
}

/// Holds the checked parent open so a path rename cannot redirect bind or cleanup.
struct SocketPath {
    directory: File,
    name: CString,
    anchored: PathBuf,
}

impl SocketPath {
    fn open(path: &Path, server: bool) -> Result<Self> {
        if !path.is_absolute() {
            return Err(invalid("UNSAFE_CONTROL_SOCKET"));
        }
        let parent = path.parent().ok_or(invalid("UNSAFE_CONTROL_SOCKET"))?;
        let name = path.file_name().ok_or(invalid("UNSAFE_CONTROL_SOCKET"))?;
        if parent.canonicalize()? != parent {
            return Err(invalid("UNSAFE_CONTROL_SOCKET"));
        }
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(parent)?;
        let metadata = directory.metadata()?;
        if !metadata.is_dir()
            || (server && metadata.uid() != uid())
            || metadata.mode() & 0o7022 != 0
        {
            return Err(invalid("UNSAFE_CONTROL_DIRECTORY"));
        }
        // Compare the checked path with the pinned directory before using it. A later rename
        // cannot redirect operations, which use the open descriptor instead of this path.
        let current = std::fs::symlink_metadata(parent)?;
        if current.dev() != metadata.dev() || current.ino() != metadata.ino() {
            return Err(invalid("CONTROL_DIRECTORY_CHANGED"));
        }
        let anchored = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd())).join(name);
        Ok(Self {
            directory,
            name: CString::new(name.as_bytes()).map_err(|_| invalid("UNSAFE_CONTROL_SOCKET"))?,
            anchored,
        })
    }

    fn metadata(&self) -> io::Result<libc::stat> {
        // SAFETY: both pointers are valid for the duration of fstatat, and the directory
        // descriptor stays open. AT_SYMLINK_NOFOLLOW inspects the named entry itself.
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        let result = unsafe {
            libc::fstatat(
                self.directory.as_raw_fd(),
                self.name.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if result == -1 {
            Err(io::Error::last_os_error())
        } else {
            // SAFETY: successful fstatat initialized the complete stat structure.
            Ok(unsafe { stat.assume_init() })
        }
    }

    fn unlink_if(&self, device: u64, inode: u64) {
        if self
            .metadata()
            .is_ok_and(|stat| stat.st_dev == device && stat.st_ino == inode)
        {
            // SAFETY: the descriptor and NUL-terminated name are valid. Only the entry whose
            // identity we recorded is removed; same-uid malicious replacement is outside the
            // trusted-directory boundary, as with all controls available to that uid.
            unsafe {
                libc::unlinkat(self.directory.as_raw_fd(), self.name.as_ptr(), 0);
            }
        }
    }
}

struct SocketGuard {
    path: SocketPath,
    device: u64,
    inode: u64,
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        self.path.unlink_if(self.device, self.inode);
    }
}

#[derive(Clone, Copy)]
pub(super) struct AdminAccess {
    pub network: bee_core::NetworkId,
    pub public: [u8; 32],
    pub local_operator: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminChallenge {
    v: u8,
    network: Hex<32>,
    nonce: Hex<32>,
}

fn admin_input(network: &[u8; 32], nonce: &[u8; 32], request: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(b"bee-admin-request-v1\0".len() + 96);
    input.extend_from_slice(b"bee-admin-request-v1\0");
    input.extend_from_slice(network);
    input.extend_from_slice(nonce);
    input.extend_from_slice(&Sha256::digest(request));
    input
}

pub(super) struct Request {
    pub bytes: Vec<u8>,
    pub reply: oneshot::Sender<Value>,
    pub admin: Option<AdminAccess>,
    /// 本机订阅连接的内部动作：只由订阅连接构造，这个分支不从 JSON 反序列化，
    /// 外部请求无法选到它，也没有同名方法可以伪造。
    pub subscription: Option<super::mgmt_api::Subscription>,
}

pub(super) struct Server {
    pub receiver: mpsc::Receiver<Option<Request>>,
    accept: Vec<JoinHandle<Result<()>>>,
    tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
    sockets: Vec<SocketGuard>,
}

impl Server {
    #[cfg(test)]
    pub fn bind(path: &Path) -> Result<Self> {
        Self::bind_pair(path, None)
    }

    pub fn bind_pair(member: &Path, admin: Option<(&Path, AdminAccess)>) -> Result<Self> {
        let (sender, receiver) = mpsc::channel(16);
        let mut server = Self {
            receiver,
            accept: Vec::new(),
            tasks: Arc::new(Mutex::new(Vec::new())),
            sockets: Vec::new(),
        };
        let limits = Limits {
            waits: Arc::new(Semaphore::new(MAX_WAITERS)),
            streams: Arc::new(Semaphore::new(STREAMS)),
        };
        server.listen(member, None, sender.clone(), limits.clone())?;
        if let Some((path, access)) = admin {
            server.listen(path, Some(access), sender, limits)?;
        }
        Ok(server)
    }

    fn listen(
        &mut self,
        path: &Path,
        admin: Option<AdminAccess>,
        sender: mpsc::Sender<Option<Request>>,
        limits: Limits,
    ) -> Result<()> {
        let path = SocketPath::open(path, true)?;
        match path.metadata() {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Ok(_) => return Err(invalid("CONTROL_SOCKET_EXISTS")),
            Err(error) => return Err(error.into()),
        }
        let listener = UnixListener::bind(&path.anchored)?;
        let stat = path.metadata()?;
        let guard = SocketGuard {
            path,
            device: stat.st_dev,
            inode: stat.st_ino,
        };
        if stat.st_mode & libc::S_IFMT != libc::S_IFSOCK || stat.st_uid != uid() {
            return Err(invalid("UNSAFE_CONTROL_SOCKET"));
        }
        let directory = guard.path.directory.metadata()?;
        if admin.is_none() && stat.st_gid != directory.gid() {
            return Err(invalid("UNSAFE_CONTROL_SOCKET"));
        }
        let mode = if admin.is_some() { 0o600 } else { 0o660 };
        std::fs::set_permissions(&guard.path.anchored, std::fs::Permissions::from_mode(mode))?;
        let owned_tasks = self.tasks.clone();
        let slots = Arc::new(Semaphore::new(CONNECTIONS));
        let accept = tokio::spawn(async move {
            loop {
                let (stream, _) = match listener.accept().await {
                    Ok(accepted) => accepted,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error.into()),
                };
                reap_finished(&owned_tasks).await?;
                let Ok(slot) = slots.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                if admin.is_some() && !same_user(&stream) {
                    continue;
                }
                let sender = sender.clone();
                let limits = limits.clone();
                let deadline = Instant::now() + DEADLINE;
                let task = tokio::spawn(async move {
                    let _ = serve_connection(stream, sender, admin, slot, limits, deadline).await;
                });
                let mut tasks = owned_tasks.lock().expect("control task list poisoned");
                tasks.push(task);
            }
        });
        self.accept.push(accept);
        self.sockets.push(guard);
        Ok(())
    }

    pub fn stop_accepting(&mut self) {
        for task in &self.accept {
            task.abort();
        }
        self.receiver.close();
        while let Ok(Some(request)) = self.receiver.try_recv() {
            let _ = request.reply.send(json!({
                "event": "command_error", "reason": "CONTROL_STOPPING"
            }));
        }
    }

    pub async fn check(&mut self) -> Result<()> {
        if let Some(index) = self.accept.iter().position(|task| task.is_finished()) {
            return match self.accept.swap_remove(index).await {
                Ok(Err(error)) => Err(error),
                _ => Err(invalid("CONTROL_LISTENER_STOPPED")),
            };
        }
        reap_finished(&self.tasks).await
    }

    pub async fn quiesce(&mut self) -> Result<()> {
        self.stop_accepting();
        let mut accepted = Ok(());
        for task in self.accept.drain(..) {
            accepted = accepted.and(match task.await {
                Ok(result) => result,
                Err(error) if error.is_cancelled() => Ok(()),
                Err(_) => Err(invalid("CONTROL_TASK_FAILED")),
            });
        }
        accepted.and(reap_finished(&self.tasks).await)
    }

    /// Call after business cleanup and after sending the stop reply. Connections keep their
    /// original deadline, so an unresponsive peer cannot extend shutdown indefinitely.
    pub async fn close(&mut self) -> Result<()> {
        let mut result = self.quiesce().await;
        let tasks = std::mem::take(&mut *self.tasks.lock().expect("control task list poisoned"));
        let deadline = Instant::now() + DEADLINE;
        for mut task in tasks {
            match timeout_at(deadline, &mut task).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => result = Err(invalid("CONTROL_TASK_FAILED")),
                Err(_) => {
                    task.abort();
                    if task.await.is_err_and(|error| !error.is_cancelled()) {
                        result = Err(invalid("CONTROL_TASK_FAILED"));
                    }
                }
            }
        }
        self.sockets.clear();
        result
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        for task in &self.accept {
            task.abort();
        }
        for task in self
            .tasks
            .lock()
            .expect("control task list poisoned")
            .iter()
        {
            task.abort();
        }
        // The guard removes only this invocation's socket, including failed startup.
        self.sockets.clear();
    }
}

async fn reap_finished(tasks: &Mutex<Vec<JoinHandle<()>>>) -> Result<()> {
    let completed = {
        let mut tasks = tasks.lock().expect("control task list poisoned");
        let mut completed = Vec::new();
        let mut index = 0;
        while index < tasks.len() {
            if tasks[index].is_finished() {
                completed.push(tasks.swap_remove(index));
            } else {
                index += 1;
            }
        }
        completed
    };
    let mut result = Ok(());
    for task in completed {
        if task.await.is_err() {
            result = Err(invalid("CONTROL_TASK_FAILED"));
        }
    }
    result
}

fn same_user(stream: &UnixStream) -> bool {
    stream
        .peer_cred()
        .is_ok_and(|credential| credential.uid() == uid())
}

async fn read_line(stream: &UnixStream, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        stream.readable().await?;
        match stream.try_read(&mut buffer) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "CONTROL_EOF")),
            Ok(length) => {
                if bytes.len().saturating_add(length) > limit {
                    return Err(io::Error::new(
                        io::ErrorKind::FileTooLarge,
                        "CONTROL_TOO_LARGE",
                    ));
                }
                if let Some(end) = buffer[..length].iter().position(|byte| *byte == b'\n') {
                    if end + 1 != length {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "CONTROL_PIPELINE",
                        ));
                    }
                    bytes.extend_from_slice(&buffer[..length]);
                    return Ok(bytes);
                }
                bytes.extend_from_slice(&buffer[..length]);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
    }
}

async fn write_all(stream: &UnixStream, bytes: &[u8]) -> io::Result<()> {
    let mut written = 0;
    while written < bytes.len() {
        stream.writable().await?;
        match stream.try_write(&bytes[written..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "CONTROL_WRITE_ZERO",
                ));
            }
            Ok(length) => written += length,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

struct ResponseBuffer(Vec<u8>);
impl io::Write for ResponseBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.0.len().saturating_add(bytes.len()) >= MAX_OUTPUT {
            return Err(io::Error::other("CONTROL_RESPONSE_TOO_LARGE"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

async fn authenticate_admin(
    stream: &UnixStream,
    access: AdminAccess,
    deadline: Instant,
) -> Result<Vec<u8>> {
    let nonce = bee_core::random::<32>()?;
    let challenge = AdminChallenge {
        v: 1,
        network: Hex(access.network),
        nonce: Hex(nonce),
    };
    let mut encoded = serde_json::to_vec(&challenge).map_err(|_| invalid("CONTROL_AUTH_FAILED"))?;
    encoded.push(b'\n');
    timeout_at(deadline, write_all(stream, &encoded))
        .await
        .map_err(|_| invalid("CONTROL_AUTH_FAILED"))??;

    let line = timeout_at(deadline, read_line(stream, MAX_INPUT + ADMIN_PREFIX)).await;
    let oversized = matches!(&line, Ok(Err(err)) if err.kind() == io::ErrorKind::FileTooLarge);
    let verified = (|| {
        let bytes = line.ok()?.ok()?;
        if bytes.len() <= ADMIN_PREFIX + 1
            || bytes[128] != b' '
            || bytes[ADMIN_PREFIX..].contains(&b'\r')
        {
            return None;
        }
        let signature = std::str::from_utf8(&bytes[..128])
            .ok()
            .and_then(|text| management_rpc::decode::<64>(text).ok())?;
        let request = &bytes[ADMIN_PREFIX..bytes.len() - 1];
        let input = admin_input(&access.network, &nonce, request);
        bee_core::identity::verify_signature(&access.public, &input, &signature).ok()?;
        Some(bytes[ADMIN_PREFIX..].to_vec())
    })();
    match verified {
        Some(bytes) => Ok(bytes),
        None => {
            let _ = timeout_at(
                deadline,
                write_response(
                    stream,
                    super::mgmt_api::error(
                        Value::Null,
                        if oversized {
                            "REQUEST_TOO_LARGE"
                        } else {
                            "UNAUTHENTICATED"
                        },
                        if oversized {
                            "The request exceeds the admin frame limit"
                        } else {
                            "Admin authentication failed"
                        },
                    ),
                ),
            )
            .await;
            Err(invalid("CONTROL_AUTH_FAILED"))
        }
    }
}

async fn serve_connection(
    stream: UnixStream,
    sender: mpsc::Sender<Option<Request>>,
    admin: Option<AdminAccess>,
    slot: tokio::sync::OwnedSemaphorePermit,
    limits: Limits,
    deadline: Instant,
) -> Result<()> {
    let bytes = if let Some(access) = admin {
        authenticate_admin(&stream, access, deadline).await?
    } else {
        timeout_at(deadline, read_line(&stream, MAX_INPUT))
            .await
            .map_err(|_| invalid("CONTROL_READ_TIMEOUT"))??
    };
    let envelope = serde_json::from_slice::<Value>(&bytes).ok();
    // 订阅是已认证的流式连接：它换用独立的 2 个配额，不占普通 8 槽。
    if let Some(admin) = admin.filter(|_| envelope.as_ref().is_some_and(is_subscribe)) {
        let id = envelope
            .as_ref()
            .and_then(|value| value.get("id").cloned())
            .unwrap_or(Value::Null);
        let Ok(stream_slot) = limits.streams.try_acquire_owned() else {
            return timeout_at(
                deadline,
                write_response(
                    &stream,
                    super::mgmt_api::error(id, "RESOURCE_EXHAUSTED", "Too many event subscribers"),
                ),
            )
            .await
            .map_err(|_| invalid("CONTROL_RESULT_UNKNOWN"))?;
        };
        drop(slot);
        // 每次订阅分配一个新的内部编号：客户端自选的请求 `id` 可能重复，不能当作位置。
        let number = STREAM_SLOT.fetch_add(1, Ordering::Relaxed);
        return serve_subscription(
            Subscribed {
                stream,
                slot: stream_slot,
                bytes,
                admin,
                number,
            },
            &sender,
        )
        .await;
    }
    let wait = admin.is_some() && envelope.as_ref().is_some_and(is_wait);
    let slot = if wait {
        match limits.waits.try_acquire_owned() {
            Ok(wait_slot) => {
                drop(slot);
                wait_slot
            }
            Err(_) => {
                let id = envelope
                    .and_then(|value| value.get("id").cloned())
                    .unwrap_or(Value::Null);
                return timeout_at(
                    deadline,
                    write_response(
                        &stream,
                        super::mgmt_api::error(id, "RESOURCE_EXHAUSTED", "Too many commit waiters"),
                    ),
                )
                .await
                .map_err(|_| invalid("CONTROL_RESULT_UNKNOWN"))?;
            }
        }
    } else {
        slot
    };
    let deadline = if wait {
        Instant::now() + WAIT_DEADLINE
    } else {
        deadline
    };
    let (reply, response) = oneshot::channel();
    timeout_at(deadline, async {
        let _slot = slot;
        // Preserve the legacy bounded queue semantics and never perform a command after its
        // connection has already been cancelled.
        sender
            .send(Some(Request {
                bytes,
                reply,
                admin,
                subscription: None,
            }))
            .await
            .map_err(|_| invalid("CONTROL_STOPPING"))?;
        let value = response
            .await
            .map_err(|_| invalid("CONTROL_RESULT_UNKNOWN"))?;
        write_response(&stream, value).await
    })
    .await
    .map_err(|_| invalid("CONTROL_RESULT_UNKNOWN"))?
}

async fn write_response(stream: &UnixStream, value: Value) -> Result<()> {
    let mut bytes = ResponseBuffer(Vec::new());
    serde_json::to_writer(&mut bytes, &value).map_err(|_| invalid("CONTROL_RESULT_UNKNOWN"))?;
    bytes.0.push(b'\n');
    write_all(stream, &bytes.0).await?;
    Ok(())
}

/// 一帧最多等五秒的写窗口；订阅总期限在此同时生效。
async fn write_frame(stream: &UnixStream, value: &Value, deadline: Instant) -> Result<()> {
    let at = (Instant::now() + DEADLINE).min(deadline);
    timeout_at(at, write_response(stream, value.clone()))
        .await
        .map_err(|_| invalid("CONTROL_RESULT_UNKNOWN"))?
}

/// 订阅要求连接双向保持打开：读到 EOF（含写侧半关闭）、读错误或任意额外字节即终止。
/// 不缓冲也不等换行：单字节循环，仅 WouldBlock 时继续，零额外分配。
///
/// 只说明已观察到关闭或额外输入；已经写入内核的字节不因此撤回。
async fn hangup(stream: &UnixStream) {
    let mut byte = [0u8; 1];
    loop {
        if stream.readable().await.is_err() {
            return;
        }
        match stream.try_read(&mut byte) {
            Ok(_) => return,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => return,
        }
    }
}

/// 提交一条内部订阅动作并等 owner 回复。
///
/// 只等这一项：连接关闭与总期限由订阅驱动外层的 select 覆盖，这里不重复监听。
async fn exchange(
    sender: &mpsc::Sender<Option<Request>>,
    admin: AdminAccess,
    subscription: super::mgmt_api::Subscription,
    bytes: Vec<u8>,
) -> Option<Value> {
    let (reply, response) = oneshot::channel();
    sender
        .send(Some(Request {
            bytes,
            reply,
            admin: Some(admin),
            subscription: Some(subscription),
        }))
        .await
        .ok()?;
    response.await.ok()
}

/// 订阅连接：首帧之后每写完一帧才提交一次内部拉取。上一次 seq 和 epoch 只取自同一连接
/// 收到的已验 owner 响应，没有 token，也没有公开续订 ID。
///
/// 连接约定：客户端在鉴权 JSON 行之后不再发送数据，并保持连接双向打开。读到 EOF 或额外
/// 输入即终止并关闭连接。普通 RPC 不受该限制。
///
/// 关闭检测与总期限包住整个驱动：首帧请求、等 owner、每次 socket 写入和错误终态都在
/// 同一个 select 内，收到关闭或额外输入即停止，不必等下一次交互。这里只说明已观察到
/// 关闭；此前已经写进内核的字节不被撤回。守卫与专用配额在 select 返回后自然释放。
async fn serve_subscription(
    subscribed: Subscribed,
    sender: &mpsc::Sender<Option<Request>>,
) -> Result<()> {
    let Subscribed {
        stream,
        slot,
        bytes,
        admin,
        number,
    } = subscribed;
    let _slot = slot;
    let deadline = Instant::now() + SUBSCRIPTION;
    // 生命周期守卫：owner 持有发送端，本连接持有接收端到结束。连接从任一出口离开时
    // 接收端随作用域丢弃，owner 的 `Sender::is_closed()` 变为真后清理这条位置。
    // 两侧都不发送任何消息。
    let (alive, _guard) = oneshot::channel::<()>();
    let driver = async {
        let Some(first) = exchange(
            sender,
            admin,
            super::mgmt_api::Subscription::Open { number, alive },
            bytes,
        )
        .await
        else {
            return Ok(());
        };
        let Some((epoch, seq)) = frame_envelope(&first) else {
            // 首帧被拒（未知事件、撤权、治理视图不可用）：写回并关闭连接。
            return write_frame(&stream, &first, deadline).await;
        };
        write_frame(&stream, &first, deadline).await?;
        frames(&stream, sender, admin, number, epoch, seq, deadline).await
    };
    tokio::select! {
        biased;
        _ = hangup(&stream) => Ok(()),
        _ = sleep_until(deadline) => Ok(()),
        result = driver => result,
    }
}

/// 逐帧推进：每写完一帧才提交下一次拉取。
async fn frames(
    stream: &UnixStream,
    sender: &mpsc::Sender<Option<Request>>,
    admin: AdminAccess,
    stream_id: u64,
    epoch: u64,
    mut seq: u64,
    deadline: Instant,
) -> Result<()> {
    while Instant::now() < deadline {
        // 等待下一条提交没有单独的空闲上限，只受订阅总期限约束。
        let Some(frame) = exchange(
            sender,
            admin,
            super::mgmt_api::Subscription::Next {
                number: stream_id,
                epoch,
                seq,
            },
            Vec::new(),
        )
        .await
        else {
            return Ok(());
        };
        // owner 是唯一权威：错误 envelope 直接写回后终止连接。
        if frame.get("error").is_some() {
            return write_frame(stream, &frame, deadline).await;
        }
        // 后续帧是顶层 event/seq，不包在 result 里；其他形状都不再往后推序号。
        let next = frame
            .get("event")
            .filter(|event| event.as_str() == Some("commit_persisted"))
            .and(frame.get("seq"))
            .and_then(Value::as_str)
            .and_then(|next| next.parse::<u64>().ok())
            .filter(|next| Some(*next) == seq.checked_add(1));
        let Some(next) = next else {
            return Ok(());
        };
        seq = next;
        write_frame(stream, &frame, deadline).await?;
    }
    Ok(())
}

fn frame_envelope(value: &Value) -> Option<(u64, u64)> {
    let result = value.get("result")?;
    if result.get("event").and_then(Value::as_str) != Some("subscribed") {
        return None;
    }
    management_rpc::decode::<32>(result.get("network")?.as_str()?).ok()?;
    management_rpc::decode::<32>(result.get("head_id")?.as_str()?).ok()?;
    let epoch = result.get("epoch")?.as_str()?.parse().ok()?;
    let head = result.get("head_seq")?.as_str()?.parse().ok()?;
    Some((epoch, head))
}

/// Executes exactly one local request. Once bytes have been submitted, any missing or invalid
/// result is unknown: a transport failure cannot reverse an already committed command.
pub(super) async fn client(path: &Path, command: &str) -> Result<Value> {
    client_inner(path, command, None).await
}

pub(super) async fn admin_client(
    path: &Path,
    command: &str,
    identity: &bee_core::identity::Identity,
) -> Result<Value> {
    client_inner(path, command, Some(identity)).await
}

async fn client_inner(
    path: &Path,
    command: &str,
    identity: Option<&bee_core::identity::Identity>,
) -> Result<Value> {
    if identity.is_some() && command.len() >= MAX_INPUT {
        return Err(invalid("REQUEST_TOO_LARGE"));
    }
    if command.len() >= MAX_INPUT || command.contains('\n') || command.contains('\r') {
        return Err(invalid("BAD_CONTROL_COMMAND"));
    }
    let request: Value =
        serde_json::from_str(command).map_err(|_| invalid("BAD_CONTROL_COMMAND"))?;
    let wait = identity.is_some() && is_wait(&request);
    let path = SocketPath::open(path, false)?;
    let stat = path.metadata()?;
    let directory = path.directory.metadata()?;
    let mode = stat.st_mode & 0o7777;
    let shared = identity.is_none()
        && mode == 0o660
        && stat.st_uid == directory.uid()
        && stat.st_gid == directory.gid();
    let private = mode == 0o600 && stat.st_uid == uid() && stat.st_uid == directory.uid();
    if stat.st_mode & libc::S_IFMT != libc::S_IFSOCK || !(shared || private) {
        return Err(invalid("UNSAFE_CONTROL_SOCKET"));
    }
    let deadline = Instant::now() + DEADLINE;
    let stream = timeout_at(deadline, UnixStream::connect(&path.anchored))
        .await
        .map_err(|_| invalid("CONTROL_CONNECT_TIMEOUT"))??;
    if identity.is_some() && !same_user(&stream) {
        return Err(invalid("UNSAFE_CONTROL_PEER"));
    }
    let mut request = if let Some(identity) = identity {
        let challenge = timeout_at(deadline, read_line(&stream, MAX_CHALLENGE))
            .await
            .map_err(|_| invalid("CONTROL_AUTH_HANDSHAKE_FAILED"))?
            .map_err(|_| invalid("CONTROL_AUTH_HANDSHAKE_FAILED"))?;
        if challenge.contains(&b'\r') {
            return Err(invalid("CONTROL_AUTH_HANDSHAKE_FAILED"));
        }
        let challenge: AdminChallenge = serde_json::from_slice(&challenge)
            .map_err(|_| invalid("CONTROL_AUTH_HANDSHAKE_FAILED"))?;
        if challenge.v != 1 {
            return Err(invalid("CONTROL_AUTH_HANDSHAKE_FAILED"));
        }
        let input = admin_input(&challenge.network.0, &challenge.nonce.0, command.as_bytes());
        let signature = identity.sign(&input);
        let mut request = management_rpc::hex(&signature).into_bytes();
        request.push(b' ');
        request.extend_from_slice(command.as_bytes());
        request
    } else {
        command.as_bytes().to_vec()
    };
    request.push(b'\n');
    // Even a failed write can have delivered the final bytes to the kernel. Conservatively
    // report unknown after starting submission rather than inviting an unsafe retry.
    let deadline = if wait {
        Instant::now() + WAIT_DEADLINE
    } else {
        deadline
    };
    timeout_at(deadline, async {
        write_all(&stream, &request).await?;
        let response = read_line(&stream, MAX_OUTPUT).await?;
        serde_json::from_slice(&response)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "CONTROL_BAD_RESPONSE"))
    })
    .await
    .map_err(|_| invalid("CONTROL_RESULT_UNKNOWN"))?
    .map_err(|_| invalid("CONTROL_RESULT_UNKNOWN"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Directory(PathBuf);
    impl Directory {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "ctl-{:x}-{:x}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn run(future: impl std::future::Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future);
    }

    #[test]
    fn instance_directory_is_removed_only_after_our_successful_bind() {
        run(async {
            let root = Directory::new();
            std::fs::set_permissions(&root.0, std::fs::Permissions::from_mode(0o755)).unwrap();
            let path = root.0.join("home/member.sock");
            let mut guard = RuntimeDirectory::create(&root.0, "home").unwrap();
            let mut server = Server::bind(&path).unwrap();
            guard.mark_bound();
            server.close().await.unwrap();
            drop(server);
            drop(guard);
            assert!(!path.parent().unwrap().exists());
            std::fs::DirBuilder::new()
                .mode(0o755)
                .create(path.parent().unwrap())
                .unwrap();
            std::fs::set_permissions(
                path.parent().unwrap(),
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
            let mut existing = RuntimeDirectory::create(&root.0, "home").unwrap();
            let mut server = Server::bind(&path).unwrap();
            existing.mark_bound();
            server.close().await.unwrap();
            drop(server);
            drop(existing);
            assert!(
                path.parent().unwrap().is_dir(),
                "preexisting directory must survive"
            );
            std::fs::remove_dir(path.parent().unwrap()).unwrap();

            let guard = RuntimeDirectory::create(&root.0, "home").unwrap();
            let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
            assert!(matches!(
                Server::bind(&path),
                Err(Error::Invalid("CONTROL_SOCKET_EXISTS"))
            ));
            drop(guard);
            assert!(
                path.exists(),
                "a failed bind must not remove an existing socket"
            );
            drop(listener);
            std::fs::remove_file(&path).unwrap();
            std::fs::remove_dir(path.parent().unwrap()).unwrap();

            std::fs::create_dir(root.0.join("target")).unwrap();
            std::os::unix::fs::symlink(root.0.join("target"), root.0.join("home")).unwrap();
            assert!(RuntimeDirectory::create(&root.0, "home").is_err());
            assert!(
                std::fs::symlink_metadata(root.0.join("home"))
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
        });
    }

    #[test]
    fn member_and_admin_socket_permissions_follow_their_roles() {
        run(async {
            let directory = Directory::new();
            std::fs::set_permissions(&directory.0, std::fs::Permissions::from_mode(0o755)).unwrap();
            let member = directory.0.join("member.sock");
            let admin = directory.0.join("admin.sock");
            let identity = bee_core::identity::Identity::generate().unwrap();
            let access = AdminAccess {
                network: [3; 32],
                public: identity.public(),
                local_operator: true,
            };
            let mut server = Server::bind_pair(&member, Some((&admin, access))).unwrap();
            assert_eq!(
                std::fs::symlink_metadata(&member).unwrap().mode() & 0o7777,
                0o660
            );
            assert_eq!(
                std::fs::symlink_metadata(&admin).unwrap().mode() & 0o7777,
                0o600
            );
            let client_path = member.clone();
            let waiting =
                tokio::spawn(async move { client(&client_path, r#"{"op":"status"}"#).await });
            let request = server.receiver.recv().await.unwrap().unwrap();
            request.reply.send(json!({"ok":true})).unwrap();
            assert_eq!(waiting.await.unwrap().unwrap(), json!({"ok":true}));
            // 旧版私有 member socket 仍可由同 UID 客户端使用。
            std::fs::set_permissions(&member, std::fs::Permissions::from_mode(0o600)).unwrap();
            let client_path = member.clone();
            let waiting =
                tokio::spawn(async move { client(&client_path, r#"{"op":"status"}"#).await });
            let request = server.receiver.recv().await.unwrap().unwrap();
            request.reply.send(json!({"ok":true})).unwrap();
            assert_eq!(waiting.await.unwrap().unwrap(), json!({"ok":true}));
            server.close().await.unwrap();
        });
    }

    #[test]
    fn listener_failure_and_panicking_connection_are_errors_after_cleanup() {
        run(async {
            for listener_fault in [false, true] {
                let directory = Directory::new();
                let path = directory.0.join("control.sock");
                let mut server = Server::bind(&path).unwrap();
                // Inject a task failure, not a fabricated peer or protocol state. Both
                // failures must reach the lifecycle owner and still remove its socket.
                if listener_fault {
                    let accept = server.accept.pop().unwrap();
                    accept.abort();
                    let _ = accept.await;
                    server.accept.push(tokio::spawn(async {
                        Err(Error::Invalid("TEST_LISTENER_FAILURE"))
                    }));
                    while !server.accept[0].is_finished() {
                        tokio::task::yield_now().await;
                    }
                } else {
                    server.tasks.lock().unwrap().push(tokio::spawn(async {
                        panic!("injected control connection task failure");
                    }));
                }
                assert!(server.close().await.is_err());
                assert!(!path.exists());
            }
        });
    }

    #[test]
    fn concurrent_connections_keep_their_own_reply_and_close_removes_socket() {
        run(async {
            let directory = Directory::new();
            let path = directory.0.join("control.sock");
            let mut server = Server::bind(&path).unwrap();
            let first_path = path.clone();
            let first = tokio::spawn(async move { client(&first_path, r#"{"op":"first"}"#).await });
            let second_path = path.clone();
            let second =
                tokio::spawn(async move { client(&second_path, r#"{"op":"second"}"#).await });
            let a = server.receiver.recv().await.unwrap().unwrap();
            let b = server.receiver.recv().await.unwrap().unwrap();
            let va: Value = serde_json::from_slice(&a.bytes).unwrap();
            let vb: Value = serde_json::from_slice(&b.bytes).unwrap();
            b.reply.send(vb).unwrap();
            a.reply.send(va).unwrap();
            assert_eq!(first.await.unwrap().unwrap(), json!({"op":"first"}));
            assert_eq!(second.await.unwrap().unwrap(), json!({"op":"second"}));
            server.close().await.unwrap();
            assert!(!path.exists());
        });
    }

    #[test]
    fn path_checks_reject_unsafe_parents_existing_targets_and_symlinks() {
        run(async {
            let directory = Directory::new();
            let path = directory.0.join("control.sock");
            std::fs::set_permissions(&directory.0, std::fs::Permissions::from_mode(0o775)).unwrap();
            assert!(matches!(
                Server::bind(&path),
                Err(Error::Invalid("UNSAFE_CONTROL_DIRECTORY"))
            ));
            std::fs::set_permissions(&directory.0, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::write(&path, b"retained").unwrap();
            assert!(matches!(
                Server::bind(&path),
                Err(Error::Invalid("CONTROL_SOCKET_EXISTS"))
            ));
            assert_eq!(std::fs::read(&path).unwrap(), b"retained");
            std::fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink(directory.0.join("absent"), &path).unwrap();
            assert!(matches!(
                Server::bind(&path),
                Err(Error::Invalid("CONTROL_SOCKET_EXISTS"))
            ));
            assert!(
                std::fs::symlink_metadata(&path)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
        });
    }

    #[test]
    fn replacement_survives_cleanup_and_lost_reply_is_unknown() {
        run(async {
            let directory = Directory::new();
            let path = directory.0.join("control.sock");
            let mut server = Server::bind(&path).unwrap();
            let client_path = path.clone();
            let waiting =
                tokio::spawn(async move { client(&client_path, r#"{"op":"mutation"}"#).await });
            let request = server.receiver.recv().await.unwrap().unwrap();
            drop(request.reply);
            assert!(matches!(
                waiting.await.unwrap(),
                Err(Error::Invalid("CONTROL_RESULT_UNKNOWN"))
            ));
            std::fs::remove_file(&path).unwrap();
            std::fs::write(&path, b"replacement").unwrap();
            server.close().await.unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), b"replacement");
        });
    }

    #[test]
    fn shutdown_delivers_stop_reply_before_waiting_for_connection_tasks() {
        run(async {
            let directory = Directory::new();
            let path = directory.0.join("control.sock");
            let mut server = Server::bind(&path).unwrap();
            let client_path = path.clone();
            let waiting =
                tokio::spawn(async move { client(&client_path, r#"{"op":"stop"}"#).await });
            let request = server.receiver.recv().await.unwrap().unwrap();
            server.stop_accepting();
            request.reply.send(json!({"event":"stopped"})).unwrap();
            server.close().await.unwrap();
            assert_eq!(waiting.await.unwrap().unwrap(), json!({"event":"stopped"}));
            assert!(!path.exists());
        });
    }

    #[test]
    fn an_oversized_committed_response_is_unknown_and_never_truncated() {
        run(async {
            let directory = Directory::new();
            let path = directory.0.join("control.sock");
            let mut server = Server::bind(&path).unwrap();
            let client_path = path.clone();
            let waiting =
                tokio::spawn(async move { client(&client_path, r#"{"op":"mutation"}"#).await });
            let request = server.receiver.recv().await.unwrap().unwrap();
            request
                .reply
                .send(json!({"committed":true,"body":"x".repeat(MAX_OUTPUT)}))
                .unwrap();
            assert!(matches!(
                waiting.await.unwrap(),
                Err(Error::Invalid("CONTROL_RESULT_UNKNOWN"))
            ));
            server.close().await.unwrap();
        });
    }

    #[test]
    fn eight_slow_connections_are_bounded_and_expire_before_new_work() {
        run(async {
            tokio::time::timeout(Duration::from_secs(8), async {
                let directory = Directory::new();
                let path = directory.0.join("control.sock");
                let mut server = Server::bind(&path).unwrap();
                let mut slow = Vec::new();
                for _ in 0..CONNECTIONS {
                    slow.push(UnixStream::connect(&path).await.unwrap());
                }
                loop {
                    let admitted = server.tasks.lock().unwrap().len();
                    if admitted == CONNECTIONS {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
                let refused = UnixStream::connect(&path).await.unwrap();
                assert_eq!(
                    read_line(&refused, MAX_OUTPUT).await.unwrap_err().kind(),
                    io::ErrorKind::UnexpectedEof
                );
                assert!(server.receiver.try_recv().is_err());
                // No request bytes are sent: the actual five-second admission deadline must
                // release these peers. A test-only deadline would miss the resource contract.
                for stream in slow {
                    assert_eq!(
                        read_line(&stream, MAX_OUTPUT).await.unwrap_err().kind(),
                        io::ErrorKind::UnexpectedEof
                    );
                }
                loop {
                    let finished = server
                        .tasks
                        .lock()
                        .unwrap()
                        .iter()
                        .all(JoinHandle::is_finished);
                    if finished {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
                assert!(server.receiver.try_recv().is_err());
                let client_path = path.clone();
                let healthy =
                    tokio::spawn(async move { client(&client_path, r#"{"op":"status"}"#).await });
                let request = server.receiver.recv().await.unwrap().unwrap();
                request.reply.send(json!({"event":"status"})).unwrap();
                assert_eq!(healthy.await.unwrap().unwrap(), json!({"event":"status"}));
                server.close().await.unwrap();
            })
            .await
            .expect("slow controls did not release their fixed five-second slots");
        });
    }

    #[test]
    fn oversized_input_never_enters_the_member_queue() {
        run(async {
            tokio::time::timeout(Duration::from_secs(8), async {
                let directory = Directory::new();
                let path = directory.0.join("control.sock");
                let mut server = Server::bind(&path).unwrap();
                let stream = UnixStream::connect(&path).await.unwrap();
                let mut bytes = vec![b' '; MAX_INPUT + 1];
                *bytes.last_mut().unwrap() = b'\n';
                // A peer can be closed during the final write when the size limit is reached.
                let _ = write_all(&stream, &bytes).await;
                let rejected = read_line(&stream, MAX_OUTPUT).await.unwrap_err().kind();
                assert!(matches!(
                    rejected,
                    io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                ));
                assert!(server.receiver.try_recv().is_err());
                server.close().await.unwrap();
            })
            .await
            .expect("oversized control input was not rejected within the original deadline");
        });
    }

    #[test]
    fn oversized_admin_frame_is_rejected_before_owner_dispatch() {
        run(async {
            let directory = Directory::new();
            let member = directory.0.join("member.sock");
            let path = directory.0.join("admin.sock");
            let signer = bee_core::identity::Identity::generate().unwrap();
            let access = AdminAccess {
                network: [3; 32],
                public: signer.public(),
                local_operator: true,
            };
            let mut server = Server::bind_pair(&member, Some((&path, access))).unwrap();
            let stream = UnixStream::connect(&path).await.unwrap();
            let _: AdminChallenge =
                serde_json::from_slice(&read_line(&stream, MAX_CHALLENGE).await.unwrap()).unwrap();
            let mut bytes = vec![b' '; MAX_INPUT + ADMIN_PREFIX + 1];
            *bytes.last_mut().unwrap() = b'\n';
            write_all(&stream, &bytes).await.unwrap();
            let response: Value =
                serde_json::from_slice(&read_line(&stream, MAX_OUTPUT).await.unwrap()).unwrap();
            assert_eq!(response["error"]["code"], "REQUEST_TOO_LARGE");
            assert_eq!(response["id"], Value::Null);
            assert!(server.receiver.try_recv().is_err());
            server.close().await.unwrap();
        });
    }

    #[test]
    fn disconnected_client_does_not_take_an_admitted_command_from_its_owner() {
        run(async {
            tokio::time::timeout(Duration::from_secs(8), async {
                let directory = Directory::new();
                let path = directory.0.join("control.sock");
                let mut server = Server::bind(&path).unwrap();
                let stream = UnixStream::connect(&path).await.unwrap();
                write_all(&stream, b"{\"op\":\"mutation\"}\n")
                    .await
                    .unwrap();
                let mut request = server.receiver.recv().await.unwrap().unwrap();
                drop(stream);
                // Expiring the response waiter must not remove the request already handed
                // to the member owner. It can finish independently and fail only delivery.
                request.reply.closed().await;
                assert_eq!(
                    serde_json::from_slice::<Value>(&request.bytes).unwrap(),
                    json!({"op":"mutation"})
                );
                assert!(request.reply.send(json!({"event":"committed"})).is_err());
                let client_path = path.clone();
                let healthy =
                    tokio::spawn(async move { client(&client_path, r#"{"op":"status"}"#).await });
                let next = server.receiver.recv().await.unwrap().unwrap();
                next.reply.send(json!({"event":"status"})).unwrap();
                assert_eq!(healthy.await.unwrap().unwrap(), json!({"event":"status"}));
                server.close().await.unwrap();
            })
            .await
            .expect("a disconnected control client retained resources beyond its deadline");
        });
    }

    #[test]
    fn stopping_rejects_queued_work_without_claiming_it_was_executed() {
        run(async {
            tokio::time::timeout(Duration::from_secs(8), async {
                let directory = Directory::new();
                let path = directory.0.join("control.sock");
                let mut server = Server::bind(&path).unwrap();
                let client_path = path.clone();
                let waiting =
                    tokio::spawn(async move { client(&client_path, r#"{"op":"mutation"}"#).await });
                while server.receiver.is_empty() {
                    tokio::task::yield_now().await;
                }
                server.stop_accepting();
                assert_eq!(
                    waiting.await.unwrap().unwrap(),
                    json!({"event":"command_error","reason":"CONTROL_STOPPING"})
                );
                assert!(server.receiver.try_recv().is_err());
                server.close().await.unwrap();
            })
            .await
            .expect("stopping did not reject queued control work");
        });
    }

    #[test]
    fn client_refuses_wide_socket_permissions_before_submitting() {
        run(async {
            let directory = Directory::new();
            let path = directory.0.join("control.sock");
            let mut server = Server::bind(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
            assert!(matches!(
                client(&path, r#"{"op":"status"}"#).await,
                Err(Error::Invalid("UNSAFE_CONTROL_SOCKET"))
            ));
            assert!(server.receiver.try_recv().is_err());
            server.close().await.unwrap();
        });
    }
}
