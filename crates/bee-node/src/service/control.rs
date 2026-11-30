//! Bounded, same-user local control. Protocol state stays in the member owner.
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
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::{UnixListener, UnixStream},
    sync::{Semaphore, mpsc, oneshot},
    task::JoinHandle,
    time::{Instant, timeout_at},
};

const MAX_INPUT: usize = 64 * 1024;
const ADMIN_PREFIX: usize = 129;
const MAX_CHALLENGE: usize = 512;
const MAX_OUTPUT: usize = 256 * 1024;
const CONNECTIONS: usize = 8;
const DEADLINE: Duration = Duration::from_secs(5);
const WAIT_DEADLINE: Duration = Duration::from_secs(35);
pub(super) const MAX_WAITERS: usize = 32;

fn is_wait(value: &Value) -> bool {
    value.get("v").and_then(Value::as_u64) == Some(1)
        && value.get("method").and_then(Value::as_str) == Some("management.wait_commit")
}

fn invalid(reason: &'static str) -> Error {
    Error::Invalid(reason)
}

fn uid() -> u32 {
    // SAFETY: geteuid has no arguments or side effects.
    unsafe { libc::geteuid() }
}

/// Holds the checked parent open so a path rename cannot redirect bind or cleanup.
struct SocketPath {
    directory: File,
    name: CString,
    anchored: PathBuf,
}

impl SocketPath {
    fn open(path: &Path) -> Result<Self> {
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
        if !metadata.is_dir() || metadata.uid() != uid() || metadata.mode() & 0o7777 != 0o700 {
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
        let waits = Arc::new(Semaphore::new(MAX_WAITERS));
        server.listen(member, None, sender.clone(), waits.clone())?;
        if let Some((path, access)) = admin {
            server.listen(path, Some(access), sender, waits)?;
        }
        Ok(server)
    }

    fn listen(
        &mut self,
        path: &Path,
        admin: Option<AdminAccess>,
        sender: mpsc::Sender<Option<Request>>,
        waits: Arc<Semaphore>,
    ) -> Result<()> {
        let path = SocketPath::open(path)?;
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
        std::fs::set_permissions(&guard.path.anchored, std::fs::Permissions::from_mode(0o600))?;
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
                if !same_user(&stream) {
                    continue;
                }
                let sender = sender.clone();
                let waits = waits.clone();
                let deadline = Instant::now() + DEADLINE;
                let task = tokio::spawn(async move {
                    let _ = serve_connection(stream, sender, admin, slot, waits, deadline).await;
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
                        io::ErrorKind::InvalidData,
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

    let verified = async {
        let bytes = read_line(stream, MAX_INPUT + ADMIN_PREFIX).await.ok()?;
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
    };
    match timeout_at(deadline, verified).await {
        Ok(Some(bytes)) => Ok(bytes),
        _ => {
            let _ = timeout_at(
                deadline,
                write_response(
                    stream,
                    super::mgmt_api::error(
                        Value::Null,
                        "UNAUTHENTICATED",
                        "Admin authentication failed",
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
    waits: Arc<Semaphore>,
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
    let wait = admin.is_some() && envelope.as_ref().is_some_and(is_wait);
    let slot = if wait {
        match waits.try_acquire_owned() {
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
    if command.len() >= MAX_INPUT || command.contains('\n') || command.contains('\r') {
        return Err(invalid("BAD_CONTROL_COMMAND"));
    }
    let request: Value =
        serde_json::from_str(command).map_err(|_| invalid("BAD_CONTROL_COMMAND"))?;
    let wait = identity.is_some() && is_wait(&request);
    let path = SocketPath::open(path)?;
    let stat = path.metadata()?;
    if stat.st_mode & libc::S_IFMT != libc::S_IFSOCK
        || stat.st_uid != uid()
        || stat.st_mode & 0o7777 != 0o600
    {
        return Err(invalid("UNSAFE_CONTROL_SOCKET"));
    }
    let deadline = Instant::now() + DEADLINE;
    let stream = timeout_at(deadline, UnixStream::connect(&path.anchored))
        .await
        .map_err(|_| invalid("CONTROL_CONNECT_TIMEOUT"))??;
    if !same_user(&stream) {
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
                "mesh-control-{}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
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
            std::fs::set_permissions(&directory.0, std::fs::Permissions::from_mode(0o755)).unwrap();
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
