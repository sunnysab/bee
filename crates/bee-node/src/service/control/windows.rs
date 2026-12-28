//! Windows 命名管道控制端点。
use super::framing::{Stream, hangup};
use super::{
    AdminAccess, CONNECTIONS, DEADLINE, Request, invalid, read_request, reap_finished,
    streaming::{Limits, dispatch},
};
use crate::Result;
use bee_platform::pipe;
#[cfg(test)]
use serde_json::json;
use std::{
    io,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, Ordering},
    },
};
#[cfg(test)]
use tokio::net::windows::named_pipe::NamedPipeClient;
use tokio::{
    net::windows::named_pipe::NamedPipeServer,
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::{Instant, timeout_at},
};

#[cfg(test)]
pub(super) fn connect_slots(path: &Path) -> std::io::Result<NamedPipeClient> {
    pipe::connect_slots(path, CONNECTIONS)
}

pub struct Server {
    pub receiver: mpsc::Receiver<Option<Request>>,
    accept: Vec<JoinHandle<Result<()>>>,
    tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl Server {
    pub fn bind_pair(member: &Path, admin: Option<(&Path, AdminAccess)>) -> Result<Self> {
        // 全部名称先固定；任一失败时自动关闭已创建的句柄，不开始处理请求。
        let member_pipes = pipe::create_slots(member, CONNECTIONS)?;
        let admin_pipes = admin
            .map(|(path, access)| {
                pipe::create_admin_slots(path, bee_control_protocol::ADMIN_PIPE_SLOTS).map(|pipes| (pipes, access))
            })
            .transpose()?;
        let (sender, receiver) = mpsc::channel(16);
        let mut server = Self {
            receiver,
            accept: Vec::new(),
            tasks: Arc::new(Mutex::new(Vec::new())),
        };
        server.listen(member_pipes, None, sender.clone());
        if let Some((pipes, access)) = admin_pipes {
            server.listen(pipes, Some(access), sender);
        }
        Ok(server)
    }

    fn listen(
        &mut self,
        pipes: Vec<NamedPipeServer>,
        admin: Option<AdminAccess>,
        sender: mpsc::Sender<Option<Request>>,
    ) {
        let limits = Limits {
            waits: Arc::new(tokio::sync::Semaphore::new(super::MAX_WAITERS)),
            streams: Arc::new(tokio::sync::Semaphore::new(super::MAX_STREAMS)),
        };
        let slots = Arc::new(tokio::sync::Semaphore::new(CONNECTIONS));
        for pipe in pipes {
            let limits = limits.clone();
            let slots = slots.clone();
            let pipe = Arc::new(pipe);
            let sender = sender.clone();
            let tasks = self.tasks.clone();
            self.accept.push(tokio::spawn(async move {
                loop {
                    pipe.connect().await?;
                    reap_finished(&tasks).await?;
                    let connection = pipe.clone();
                    let sender = sender.clone();
                    let limits = limits.clone();
                    let Ok(slot) = slots.clone().try_acquire_owned() else {
                        connection.disconnect()?;
                        continue;
                    };
                    let (done, completed) = oneshot::channel();
                    let task = tokio::spawn(async move {
                        let start = Instant::now();
                        let deadline = start + DEADLINE;
                        let peer = Peer {
                            pipe: &connection,
                            trusted: AtomicU8::new(0),
                        };
                        if let Ok(decoded) = read_request(&peer, admin, deadline).await {
                            let trusted = admin.is_none() && peer.trusted.load(Ordering::Acquire) == 2;
                            let deadline = if trusted {
                                start + bee_control_protocol::codec::local_response_deadline(decoded.method.name)
                            } else {
                                deadline
                            };
                            let _ = dispatch(&peer, sender, admin, slot, limits, deadline, trusted, decoded).await;
                        }
                        // DisconnectNamedPipe 会丢弃尚未读取的响应。给客户端一个有界窗口，
                        // 让它读完并关闭，然后才复用该实例。
                        let _ = timeout_at(Instant::now() + DEADLINE, hangup(&peer)).await;
                        let _ = done.send(connection.disconnect());
                    });
                    tasks.lock().expect("control task list poisoned").push(task);
                    completed.await.map_err(|_| invalid("CONTROL_TASK_FAILED"))??;
                }
            }));
        }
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
        let mut result = Ok(());
        for task in self.accept.drain(..) {
            result = result.and(match task.await {
                Ok(result) => result,
                Err(error) if error.is_cancelled() => Ok(()),
                Err(_) => Err(invalid("CONTROL_TASK_FAILED")),
            });
        }
        result.and(reap_finished(&self.tasks).await)
    }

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
        result
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        for task in &self.accept {
            task.abort();
        }
        for task in self.tasks.lock().expect("control task list poisoned").iter() {
            task.abort();
        }
    }
}

/// 读到实际发送者的数据之后再查询其有效 SID，验证前不把请求交给控制协议。
struct Peer<'a> {
    pipe: &'a NamedPipeServer,
    trusted: AtomicU8,
}

impl Stream for Peer<'_> {
    async fn readable(&self) -> io::Result<()> {
        self.pipe.readable().await
    }
    async fn writable(&self) -> io::Result<()> {
        self.pipe.writable().await
    }
    fn try_read(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let size = self.pipe.try_read(buffer)?;
        if size != 0 {
            let trusted = pipe::check_client(self.pipe)?;
            self.trusted.store(u8::from(trusted) + 1, Ordering::Release);
        }
        Ok(size)
    }
    fn try_write(&self, buffer: &[u8]) -> io::Result<usize> {
        self.pipe.try_write(buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_control::fixture::{admin_client, client};
    use bee_core::identity::Identity;
    use std::path::PathBuf;
    use tokio::time::timeout;

    fn endpoint(kind: &str) -> PathBuf {
        let nonce = u64::from_be_bytes(bee_core::random().unwrap());
        PathBuf::from(format!(r"\\.\pipe\bee-control-{kind}-{nonce:x}"))
    }

    #[tokio::test]
    async fn member_and_admin_share_framing_but_only_signed_requests_reach_admin_handler() {
        let member = endpoint("member");
        let admin = endpoint("admin");
        let identity = Identity::generate().unwrap();
        let access = AdminAccess {
            network: [1; 6],
            public: identity.public(),
            local_operator: false,
        };
        let mut server = Server::bind_pair(&member, Some((&admin, access))).unwrap();

        let command = r#"{"v":1,"id":"bee-cli","method":"local.stop","params":{}}"#;
        let denied = timeout(DEADLINE, client(&admin, command)).await.unwrap();
        assert!(denied.is_err());
        tokio::task::yield_now().await;
        assert!(server.receiver.try_recv().is_err());

        for admin_request in [false, true] {
            let call = async {
                if admin_request {
                    admin_client(&admin, command, &identity).await
                } else {
                    client(&member, command).await
                }
            };
            let respond = async {
                let request = server.receiver.recv().await.unwrap().unwrap();
                assert_eq!(request.admin.is_some(), admin_request);
                assert_eq!(request.decoded.as_ref().unwrap().id, "bee-cli");
                request
                    .reply
                    .send(super::super::result(
                        "bee-cli",
                        bee_control_protocol::proto::response::Outcome::LocalStop(
                            bee_control_protocol::proto::Empty {},
                        ),
                    ))
                    .unwrap();
            };
            let (response, ()) = timeout(DEADLINE, async { tokio::join!(call, respond) }).await.unwrap();
            assert_eq!(response.unwrap()["result"], json!({}));
        }
        server.close().await.unwrap();
        assert!(connect_slots(&member).is_err());
        let mut restarted = Server::bind_pair(&member, Some((&admin, access))).unwrap();
        restarted.close().await.unwrap();
    }
}
