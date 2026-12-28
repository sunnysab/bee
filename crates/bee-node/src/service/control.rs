//! 受目录与 socket 权限约束的本地控制；协议状态由成员持有。
use crate::{Error, Result};
use bee_control_protocol::{
    Error as ProtocolError, ErrorCode,
    auth::{self, Challenge},
    codec::{self, DecodedRequest},
    frame,
    proto::{self, response::Outcome as Reply},
};
use bee_core::UncertainOperation::Control;
#[cfg(test)]
use serde_json::json;
#[cfg(unix)]
use std::{
    ffi::CString,
    fs::{File, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::PathBuf,
    sync::Arc,
};
#[cfg(any(unix, test))]
use std::{io, path::Path};
use std::{sync::Mutex, time::Duration};
#[path = "control/framing.rs"]
mod framing;
#[cfg(windows)]
#[path = "control/windows.rs"]
mod windows;

use framing::{Stream, read_frame, write_frame};

#[path = "control/streaming.rs"]
mod streaming;
#[cfg(unix)]
use streaming::{Limits, serve_connection};

pub(crate) use streaming::{MAX_STREAMS, MAX_WAITERS, Subscription};
#[cfg(unix)]
use tokio::{
    net::{UnixListener, UnixStream},
    sync::Semaphore,
};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::{Instant, timeout_at},
};
#[cfg(windows)]
pub use windows::Server;

pub const MAX_INPUT: usize = frame::MAX_REQUEST;

const CONNECTIONS: usize = bee_control_protocol::ORDINARY_CONNECTIONS;
const DEADLINE: Duration = bee_control_protocol::DEADLINE;
const WAIT_DEADLINE: Duration = bee_control_protocol::WAIT_DEADLINE;

/// 内部响应 id：合法请求回显原 id，无法确认时省略（映射为 null）。
#[derive(Clone, Debug, Default)]
pub(super) struct RpcId(Option<String>);

impl From<String> for RpcId {
    fn from(id: String) -> Self {
        Self(codec::valid_id(&id).then_some(id))
    }
}

impl From<&String> for RpcId {
    fn from(id: &String) -> Self {
        Self::from(id.clone())
    }
}

impl From<&str> for RpcId {
    fn from(id: &str) -> Self {
        Self::from(id.to_owned())
    }
}

impl From<Option<String>> for RpcId {
    fn from(id: Option<String>) -> Self {
        Self::from(id.unwrap_or_default())
    }
}

/// 构造内部响应信封的成功响应。
pub(super) fn result(id: impl Into<RpcId>, result: Reply) -> proto::Response {
    proto::Response {
        id: id.into().0,
        outcome: Some(result),
    }
}

/// 构造内部响应信封的错误响应。
pub(super) fn error(id: impl Into<RpcId>, code: &'static str, message: &'static str) -> proto::Response {
    error_with_reason(id, code, code, message)
}

/// 停止期间拒绝已排队但未执行的请求，并回显原请求 id。
fn stopping_response(request: Option<&DecodedRequest>) -> proto::Response {
    let id = request
        .map(|request| RpcId::from(request.id.clone()))
        .unwrap_or_default();
    error_with_reason(
        id,
        "MANAGEMENT_UNAVAILABLE",
        "CONTROL_STOPPING",
        "The member is stopping",
    )
}

/// 构造带具体业务 reason 的内部错误响应。
pub(super) fn error_with_reason(
    id: impl Into<RpcId>,
    code: &'static str,
    reason: &'static str,
    message: &str,
) -> proto::Response {
    let id = id.into().0;
    codec::error_response(id.as_deref(), ErrorCode::from_wire(code), reason, message)
}

fn result_timeout(elapsed: tokio::time::error::Elapsed) -> Error {
    Control.caused_by(elapsed)
}

fn invalid(reason: &'static str) -> Error {
    Error::Invalid(reason)
}

#[cfg(unix)]
fn uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// A pinned instance directory is removed only after this process successfully bound its socket.
#[cfg(unix)]
pub(super) struct RuntimeDirectory {
    parent: File,
    name: CString,
    device: u64,
    inode: u64,
    created: bool,
    bound: bool,
}

#[cfg(unix)]
impl RuntimeDirectory {
    fn create(base: &Path, name: &str) -> Result<Self> {
        if !bee_local_config::network_registry::valid_instance(name) || base.canonicalize()? != base {
            return Err(invalid("UNSAFE_RUNTIME_DIRECTORY"));
        }
        let parent = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(base)?;
        let metadata = parent.metadata()?;
        let (user, group) = (uid(), rustix::process::getegid().as_raw());
        if !metadata.is_dir() || metadata.uid() != user || metadata.gid() != group || metadata.mode() & 0o7777 != 0o755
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
        if !metadata.is_dir() || metadata.uid() != user || metadata.gid() != group || metadata.mode() & 0o7777 != 0o755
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

#[cfg(unix)]
impl Drop for RuntimeDirectory {
    fn drop(&mut self) {
        if !self.bound || !self.created {
            return;
        }
        if let Ok(stat) = rustix::fs::statat(
            &self.parent,
            self.name.as_c_str(),
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        ) && stat.st_dev == self.device
            && stat.st_ino == self.inode
        {
            let _ = rustix::fs::unlinkat(&self.parent, self.name.as_c_str(), rustix::fs::AtFlags::REMOVEDIR);
        }
    }
}

/// Prepare only the standard per-instance runtime path; other daemon paths retain their own lifecycle.
#[cfg(unix)]
pub(super) fn prepare_runtime_directory(path: &Path) -> Result<Option<RuntimeDirectory>> {
    let Some(parent) = path.parent() else {
        return Ok(None);
    };
    if path.file_name() != Some("member.sock".as_ref()) || parent.parent() != Some(Path::new("/run/bee")) {
        return Ok(None);
    }
    let name = parent
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(invalid("UNSAFE_RUNTIME_DIRECTORY"))?;
    RuntimeDirectory::create(Path::new("/run/bee"), name).map(Some)
}

/// Holds the checked parent open so a path rename cannot redirect bind or cleanup.
#[cfg(unix)]
struct SocketPath {
    directory: File,
    name: CString,
    anchored: PathBuf,
}

#[cfg(unix)]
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
        if !metadata.is_dir() || (server && metadata.uid() != uid()) || metadata.mode() & 0o7022 != 0 {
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

    fn metadata(&self) -> io::Result<rustix::fs::Stat> {
        rustix::fs::statat(
            &self.directory,
            self.name.as_c_str(),
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(Into::into)
    }

    fn unlink_if(&self, device: u64, inode: u64) {
        if self
            .metadata()
            .is_ok_and(|stat| stat.st_dev == device && stat.st_ino == inode)
        {
            // Same-uid replacement is outside the trusted-directory boundary.
            let _ = rustix::fs::unlinkat(&self.directory, self.name.as_c_str(), rustix::fs::AtFlags::empty());
        }
    }
}

#[cfg(unix)]
struct SocketGuard {
    path: SocketPath,
    device: u64,
    inode: u64,
}

#[cfg(unix)]
impl Drop for SocketGuard {
    fn drop(&mut self) {
        self.path.unlink_if(self.device, self.inode);
    }
}

#[derive(Clone, Copy)]
pub struct AdminAccess {
    pub network: bee_core::NetworkId,
    pub public: [u8; 32],
    #[cfg(unix)]
    pub local_operator: bool,
}

pub struct Request {
    /// 已严格解码的请求；订阅内部后续拉取没有请求数据。
    pub decoded: Option<DecodedRequest>,
    pub reply: oneshot::Sender<proto::Response>,
    pub admin: Option<AdminAccess>,
    /// 同一 UID 或 root 的成员控制连接；与签名管理员身份分开。
    pub trusted: bool,
    /// 本机订阅连接的内部动作：只由订阅连接构造，这个分支不从协议请求映射，
    /// 外部请求无法选到它，也没有同名方法可以伪造。
    pub subscription: Option<Subscription>,
}

impl Request {
    pub(crate) fn reject_stopping(self) {
        let _ = self.reply.send(stopping_response(self.decoded.as_ref()));
    }
}

#[cfg(unix)]
pub(super) struct Server {
    pub receiver: mpsc::Receiver<Option<Request>>,
    accept: Vec<JoinHandle<Result<()>>>,
    tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
    sockets: Vec<SocketGuard>,
}

#[cfg(unix)]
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
            streams: Arc::new(Semaphore::new(MAX_STREAMS)),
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
        let mode = 0o666;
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
                let trusted = trusted_peer(&stream);
                let sender = sender.clone();
                let limits = limits.clone();
                let deadline = Instant::now() + DEADLINE;
                let task = tokio::spawn(async move {
                    let _ = serve_connection(&stream, sender, admin, slot, limits, deadline, trusted).await;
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
            request.reject_stopping();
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

#[cfg(unix)]
impl Drop for Server {
    fn drop(&mut self) {
        for task in &self.accept {
            task.abort();
        }
        for task in self.tasks.lock().expect("control task list poisoned").iter() {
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

#[cfg(unix)]
fn trusted_peer(stream: &UnixStream) -> bool {
    stream
        .peer_cred()
        .is_ok_and(|credential| credential.uid() == uid() || credential.uid() == 0)
}

async fn write_protocol_frame(stream: &impl Stream, kind: u8, payload: &[u8]) -> Result<()> {
    write_frame(stream, kind, payload).await.map_err(Error::from)
}

async fn write_response_value(stream: &impl Stream, response: &proto::Response) -> Result<()> {
    let payload = codec::encode_response_bounded(response);
    write_protocol_frame(stream, frame::KIND_RESPONSE, &payload).await
}

async fn send_protocol_error(stream: &impl Stream, id: Option<&str>, error: &ProtocolError, deadline: Instant) {
    let reason = error.code().as_str().to_owned();
    let response = codec::error_response(id, error.code(), reason, error.message());
    let payload = codec::encode_response_bounded(&response);
    let _ = timeout_at(deadline, write_protocol_frame(stream, frame::KIND_RESPONSE, &payload)).await;
}

async fn authenticate_admin(stream: &impl Stream, access: AdminAccess, deadline: Instant) -> Result<Vec<u8>> {
    let nonce = bee_core::random::<32>()?;
    let challenge = Challenge::new(access.network, nonce);
    let payload = codec::encode_challenge(&challenge).map_err(|_| invalid("CONTROL_AUTH_FAILED"))?;
    timeout_at(deadline, write_protocol_frame(stream, frame::KIND_CHALLENGE, &payload))
        .await
        .map_err(|_| invalid("CONTROL_AUTH_FAILED"))??;

    let frame = timeout_at(deadline, read_frame(stream, deadline))
        .await
        .map_err(|_| invalid("CONTROL_AUTH_FAILED"))?
        .map_err(|_| invalid("CONTROL_AUTH_FAILED"))?;
    if frame.kind != frame::KIND_SIGNED_REQUEST {
        return Err(invalid("CONTROL_AUTH_FAILED"));
    }
    let (signature, request) =
        auth::parse_signed_payload(&frame.payload).map_err(|_| invalid("CONTROL_AUTH_FAILED"))?;
    if auth::verify_request(&access.public, &challenge, request, signature).is_err() {
        let error = ProtocolError::rejected(ErrorCode::Unauthenticated, "Admin authentication failed");
        send_protocol_error(stream, None, &error, deadline).await;
        return Err(invalid("CONTROL_AUTH_FAILED"));
    }
    Ok(request.to_vec())
}

async fn read_request(stream: &impl Stream, admin: Option<AdminAccess>, deadline: Instant) -> Result<DecodedRequest> {
    let raw = if let Some(access) = admin {
        authenticate_admin(stream, access, deadline).await?
    } else {
        let frame = timeout_at(deadline, read_frame(stream, deadline))
            .await
            .map_err(|_| invalid("CONTROL_READ_TIMEOUT"))?
            .map_err(Error::from)?;
        if frame.kind != frame::KIND_REQUEST {
            return Err(invalid("CONTROL_BAD_FRAME"));
        }
        frame.payload
    };
    match codec::decode_request(&raw) {
        Ok(decoded) => Ok(decoded),
        Err(rejected) => {
            let error = rejected.error();
            let code = error.code();
            if let Some(id) = rejected.reply_id() {
                let reason = code.as_str().to_owned();
                let response = codec::error_response(Some(id), code.clone(), reason, error.message());
                let payload = codec::encode_response_bounded(&response);
                let _ = timeout_at(deadline, write_protocol_frame(stream, frame::KIND_RESPONSE, &payload)).await;
            }
            Err(invalid("CONTROL_BAD_REQUEST"))
        }
    }
}

async fn submit(
    stream: &impl Stream,
    sender: mpsc::Sender<Option<Request>>,
    admin: Option<AdminAccess>,
    decoded: DecodedRequest,
    deadline: Instant,
    trusted: bool,
) -> Result<()> {
    let (reply, response) = oneshot::channel();
    timeout_at(deadline, async {
        // 连接取消时终止排队，避免在失去回复通道后继续提交。
        sender
            .send(Some(Request {
                decoded: Some(decoded),
                reply,
                admin,
                trusted,

                subscription: None,
            }))
            .await
            .map_err(|_| invalid("CONTROL_STOPPING"))?;
        let value = response.await.map_err(|error| Control.caused_by(error))?;
        write_response_value(stream, &value).await
    })
    .await
    .map_err(result_timeout)?
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::local_control::fixture::client;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn command(id: &str, method: &str) -> String {
        json!({"v": 1, "id": id, "method": method, "params": {}}).to_string()
    }

    fn ok_reply(id: &str) -> proto::Response {
        result(id, Reply::LocalStop(proto::Empty {}))
    }

    struct RawFrame {
        kind: u8,
        payload: Vec<u8>,
    }

    async fn read_raw_frame(stream: &mut UnixStream) -> io::Result<RawFrame> {
        let mut header = [0u8; 6];
        stream.read_exact(&mut header).await?;
        let length = u32::from_be_bytes(header[..4].try_into().expect("four bytes"));
        if !frame::valid_length_field(length) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad test frame"));
        }
        let payload_len = frame::validate_header(length, header[4], header[5])
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.message().to_owned()))?;
        let mut payload = vec![0u8; payload_len];
        stream.read_exact(&mut payload).await?;
        Ok(RawFrame {
            kind: header[5],
            payload,
        })
    }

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
            std::fs::set_permissions(path.parent().unwrap(), std::fs::Permissions::from_mode(0o755)).unwrap();
            let mut existing = RuntimeDirectory::create(&root.0, "home").unwrap();
            let mut server = Server::bind(&path).unwrap();
            existing.mark_bound();
            server.close().await.unwrap();
            drop(server);
            drop(existing);
            assert!(path.parent().unwrap().is_dir(), "preexisting directory must survive");
            std::fs::remove_dir(path.parent().unwrap()).unwrap();

            let guard = RuntimeDirectory::create(&root.0, "home").unwrap();
            let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
            assert!(matches!(
                Server::bind(&path),
                Err(Error::Invalid("CONTROL_SOCKET_EXISTS"))
            ));
            drop(guard);
            assert!(path.exists(), "a failed bind must not remove an existing socket");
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
    fn member_and_admin_sockets_allow_local_user_connections() {
        run(async {
            let directory = Directory::new();
            std::fs::set_permissions(&directory.0, std::fs::Permissions::from_mode(0o755)).unwrap();
            let member = directory.0.join("member.sock");
            let admin = directory.0.join("admin.sock");
            let identity = bee_core::identity::Identity::generate().unwrap();
            let access = AdminAccess {
                network: [3; 6],
                public: identity.public(),
                local_operator: true,
            };
            let mut server = Server::bind_pair(&member, Some((&admin, access))).unwrap();
            assert_eq!(std::fs::symlink_metadata(&member).unwrap().mode() & 0o7777, 0o666);
            assert_eq!(std::fs::symlink_metadata(&admin).unwrap().mode() & 0o7777, 0o666);
            let client_path = member.clone();
            let waiting = tokio::spawn(async move { client(&client_path, &command("status", "local.stop")).await });
            let request = server.receiver.recv().await.unwrap().unwrap();
            assert_eq!(request.decoded.as_ref().unwrap().method.name, "local.stop");
            request.reply.send(ok_reply("status")).unwrap();
            let response = waiting.await.unwrap().unwrap();
            assert_eq!(response["v"], 1);
            assert_eq!(response["id"], "status");
            assert_eq!(response["result"], json!({}));
            // 旧版私有 member socket 仍可由同 UID 客户端使用。
            std::fs::set_permissions(&member, std::fs::Permissions::from_mode(0o600)).unwrap();
            let client_path = member.clone();
            let waiting = tokio::spawn(async move { client(&client_path, &command("private", "local.stop")).await });
            let request = server.receiver.recv().await.unwrap().unwrap();
            request.reply.send(ok_reply("private")).unwrap();
            assert_eq!(waiting.await.unwrap().unwrap()["id"], "private");
            // admin socket 使用挑战认证；客户端携带同一身份。
            let admin_path = admin.clone();
            let admin_identity = identity;
            let waiting = tokio::spawn(async move {
                crate::local_control::fixture::admin_client(
                    &admin_path,
                    &command("admin-stop", "local.stop"),
                    &admin_identity,
                )
                .await
            });
            let request = server.receiver.recv().await.unwrap().unwrap();
            assert!(request.admin.is_some());
            request.reply.send(ok_reply("admin-stop")).unwrap();
            assert_eq!(waiting.await.unwrap().unwrap()["id"], "admin-stop");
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
                    server
                        .accept
                        .push(tokio::spawn(async { Err(Error::Invalid("TEST_LISTENER_FAILURE")) }));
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
            let first = tokio::spawn(async move { client(&first_path, &command("first", "local.stop")).await });
            let second_path = path.clone();
            let second = tokio::spawn(async move { client(&second_path, &command("second", "local.stop")).await });
            let a = server.receiver.recv().await.unwrap().unwrap();
            let b = server.receiver.recv().await.unwrap().unwrap();
            assert_eq!(a.decoded.as_ref().unwrap().id, "first");
            assert_eq!(b.decoded.as_ref().unwrap().id, "second");
            b.reply.send(ok_reply("second")).unwrap();
            a.reply.send(ok_reply("first")).unwrap();
            assert_eq!(first.await.unwrap().unwrap()["id"], "first");
            assert_eq!(second.await.unwrap().unwrap()["id"], "second");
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
            assert!(std::fs::symlink_metadata(&path).unwrap().file_type().is_symlink());
        });
    }

    #[test]
    fn replacement_survives_cleanup_and_lost_reply_is_unknown() {
        run(async {
            let directory = Directory::new();
            let path = directory.0.join("control.sock");
            let mut server = Server::bind(&path).unwrap();
            let client_path = path.clone();
            let waiting = tokio::spawn(async move { client(&client_path, &command("mutation", "local.stop")).await });
            let request = server.receiver.recv().await.unwrap().unwrap();
            drop(request.reply);
            assert!(matches!(
                waiting.await.unwrap(),
                Err(Error::OutcomeUnknown { operation: Control, .. })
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
            let waiting = tokio::spawn(async move { client(&client_path, &command("stop", "local.stop")).await });
            let request = server.receiver.recv().await.unwrap().unwrap();
            server.stop_accepting();
            request.reply.send(ok_reply("stop")).unwrap();
            server.close().await.unwrap();
            let response = waiting.await.unwrap().unwrap();
            assert_eq!(response["id"], "stop");
            assert_eq!(response["result"], json!({}));
            assert!(!path.exists());
        });
    }

    #[test]
    fn an_oversized_result_is_replaced_by_a_structured_error() {
        run(async {
            let directory = Directory::new();
            let path = directory.0.join("control.sock");
            let mut server = Server::bind(&path).unwrap();
            let client_path = path.clone();
            let waiting = tokio::spawn(async move {
                client(
                    &client_path,
                    &json!({
                        "v": 1,
                        "id": "candidates",
                        "method": "local.candidates",
                        "params": {"service": bee_core::encoding::hex(&[1; 16])},
                    })
                    .to_string(),
                )
                .await
            });
            let request = server.receiver.recv().await.unwrap().unwrap();
            let item = proto::LocalCandidate {
                node: Some(vec![2; 32]),
                port: Some(8080),
                definition: Some(vec![3; 32]),
                instance: Some(vec![4; 32]),
            };
            let items: Vec<_> = std::iter::repeat_n(item, 3000).collect();
            request
                .reply
                .send(result(
                    "candidates",
                    Reply::LocalCandidates(proto::LocalCandidates { items }),
                ))
                .unwrap();
            let response = waiting.await.unwrap().unwrap();
            assert_eq!(response["id"], "candidates");
            assert_eq!(response["error"]["code"], "RESOURCE_EXHAUSTED");
            assert_eq!(response["error"]["retryable"], true);
            assert!(response.get("result").is_none());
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
                let mut refused = UnixStream::connect(&path).await.unwrap();
                let mut byte = [0u8; 1];
                assert_eq!(refused.read(&mut byte).await.unwrap(), 0);
                assert!(server.receiver.try_recv().is_err());
                // No request bytes are sent: the actual five-second admission deadline must
                // release these peers. A test-only deadline would miss the resource contract.
                for mut stream in slow {
                    assert_eq!(stream.read(&mut byte).await.unwrap(), 0);
                }
                loop {
                    let finished = server.tasks.lock().unwrap().iter().all(JoinHandle::is_finished);
                    if finished {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
                assert!(server.receiver.try_recv().is_err());
                let client_path = path.clone();
                let healthy =
                    tokio::spawn(async move { client(&client_path, &command("healthy", "local.stop")).await });
                let request = server.receiver.recv().await.unwrap().unwrap();
                request.reply.send(ok_reply("healthy")).unwrap();
                assert_eq!(healthy.await.unwrap().unwrap()["id"], "healthy");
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
                let mut stream = UnixStream::connect(&path).await.unwrap();
                let mut header = [0u8; 6];
                header[..4].copy_from_slice(&((MAX_INPUT + 1) as u32).to_be_bytes());
                header[4] = frame::VERSION;
                header[5] = frame::KIND_REQUEST;
                stream.write_all(&header).await.unwrap();
                let mut byte = [0u8; 1];
                assert_eq!(stream.read(&mut byte).await.unwrap(), 0);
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
                network: [3; 6],
                public: signer.public(),
                local_operator: true,
            };
            let mut server = Server::bind_pair(&member, Some((&path, access))).unwrap();
            let mut stream = UnixStream::connect(&path).await.unwrap();
            let challenge = read_raw_frame(&mut stream).await.unwrap();
            assert_eq!(challenge.kind, frame::KIND_CHALLENGE);
            let _: Challenge = codec::decode_challenge(&challenge.payload).unwrap();
            let mut header = [0u8; 6];
            header[..4].copy_from_slice(&((frame::MAX_SIGNED_PAYLOAD + 1) as u32).to_be_bytes());
            header[4] = frame::VERSION;
            header[5] = frame::KIND_SIGNED_REQUEST;
            stream.write_all(&header).await.unwrap();
            let mut byte = [0u8; 1];
            assert_eq!(stream.read(&mut byte).await.unwrap(), 0);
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
                let mut stream = UnixStream::connect(&path).await.unwrap();
                let payload = codec::encode_request(
                    &bee_control_json::request_from_json("mutation", "local.stop", &json!({}), None).unwrap(),
                )
                .unwrap();
                let encoded = frame::encode(frame::KIND_REQUEST, &payload).unwrap();
                stream.write_all(&encoded).await.unwrap();
                let mut request = server.receiver.recv().await.unwrap().unwrap();
                drop(stream);
                // Expiring the response waiter must not remove the request already handed
                // to the member owner. It can finish independently and fail only delivery.
                request.reply.closed().await;
                assert_eq!(request.decoded.as_ref().expect("decoded request").id, "mutation");
                assert!(request.reply.send(ok_reply("mutation")).is_err());
                let client_path = path.clone();
                let healthy = tokio::spawn(async move { client(&client_path, &command("next", "local.stop")).await });
                let next = server.receiver.recv().await.unwrap().unwrap();
                next.reply.send(ok_reply("next")).unwrap();
                assert_eq!(healthy.await.unwrap().unwrap()["id"], "next");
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
                    tokio::spawn(async move { client(&client_path, &command("stop-test", "local.stop")).await });
                while server.receiver.is_empty() {
                    tokio::task::yield_now().await;
                }
                server.stop_accepting();
                let response = waiting.await.unwrap().unwrap();
                assert_eq!(response["v"], 1);
                assert_eq!(response["id"], "stop-test");
                assert_eq!(response["error"]["code"], "MANAGEMENT_UNAVAILABLE");
                assert_eq!(response["error"]["reason"], "CONTROL_STOPPING");
                assert!(server.receiver.try_recv().is_err());
                server.close().await.unwrap();
            })
            .await
            .expect("stopping did not reject queued control work");
        });
    }

    #[test]
    fn client_accepts_shared_socket_permissions_and_refuses_other_modes() {
        run(async {
            let directory = Directory::new();
            let path = directory.0.join("control.sock");
            let mut server = Server::bind(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
            let client_path = path.clone();
            let waiting = tokio::spawn(async move { client(&client_path, &command("shared", "local.stop")).await });
            let request = server.receiver.recv().await.unwrap().unwrap();
            request.reply.send(ok_reply("shared")).unwrap();
            assert_eq!(waiting.await.unwrap().unwrap()["id"], "shared");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(matches!(
                client(&path, &command("denied", "local.stop")).await,
                Err(Error::Invalid("UNSAFE_CONTROL_SOCKET"))
            ));
            assert!(server.receiver.try_recv().is_err());
            server.close().await.unwrap();
        });
    }
}

#[cfg(test)]
pub(crate) mod fixture {
    use bee_core::{Error, Result, identity::Identity};
    use serde_json::Value;
    use std::path::Path;

    pub async fn client(path: &Path, command: &str) -> Result<Value> {
        exchange(path, command, None).await
    }
    pub async fn admin_client(path: &Path, command: &str, identity: &Identity) -> Result<Value> {
        exchange(path, command, Some(identity)).await
    }
    async fn exchange(path: &Path, command: &str, identity: Option<&Identity>) -> Result<Value> {
        let invalid = Error::Invalid("BAD_CONTROL_COMMAND");
        let envelope = serde_json::from_str(command).map_err(|_| Error::Invalid("BAD_CONTROL_COMMAND"))?;
        let request = bee_control_json::request_from_envelope_json(&envelope).map_err(|_| invalid)?;
        let response = bee_control_client::exchange(path, &request, identity, None).await?;
        Ok(bee_control_json::decoded_response_to_value(&response))
    }
}
