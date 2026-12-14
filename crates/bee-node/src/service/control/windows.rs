//! Windows 命名管道控制端点。
use super::{
    AdminAccess, CONNECTIONS, DEADLINE, Limits, MAX_STREAMS, MAX_WAITERS, Request, invalid,
    reap_finished, serve_connection,
};
use crate::Result;
#[path = "windows/pipe.rs"]
mod pipe;
use super::framing::{Stream, hangup};
use serde_json::json;
use std::{
    io,
    path::Path,
    sync::{Arc, Mutex},
};
use tokio::{
    net::windows::named_pipe::{NamedPipeClient, NamedPipeServer},
    sync::{Semaphore, mpsc, oneshot},
    task::JoinHandle,
    time::{Instant, timeout_at},
};

fn slot_count(admin: bool) -> usize {
    CONNECTIONS + if admin { MAX_WAITERS + MAX_STREAMS } else { 0 }
}

pub(super) fn connect_slots(path: &Path, admin: bool) -> std::io::Result<NamedPipeClient> {
    pipe::connect_slots(path, slot_count(admin))
}

pub struct Server {
    pub receiver: mpsc::Receiver<Option<Request>>,
    accept: Vec<JoinHandle<Result<()>>>,
    tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl Server {
    pub fn bind_pair(member: &Path, admin: Option<(&Path, AdminAccess)>) -> Result<Self> {
        // 全部名称先固定；任一失败时自动关闭已创建的句柄，不开始处理请求。
        let member_pipes = pipe::create_slots(member, slot_count(false))?;
        let admin_pipes = admin
            .map(|(path, access)| {
                pipe::create_slots(path, slot_count(true)).map(|pipes| (pipes, access))
            })
            .transpose()?;
        let (sender, receiver) = mpsc::channel(16);
        let mut server = Self {
            receiver,
            accept: Vec::new(),
            tasks: Arc::new(Mutex::new(Vec::new())),
        };
        let limits = Limits {
            waits: Arc::new(Semaphore::new(MAX_WAITERS)),
            streams: Arc::new(Semaphore::new(MAX_STREAMS)),
        };
        server.listen(member_pipes, None, sender.clone(), limits.clone());
        if let Some((pipes, access)) = admin_pipes {
            server.listen(pipes, Some(access), sender, limits);
        }
        Ok(server)
    }

    fn listen(
        &mut self,
        pipes: Vec<NamedPipeServer>,
        admin: Option<AdminAccess>,
        sender: mpsc::Sender<Option<Request>>,
        limits: Limits,
    ) {
        let slots = Arc::new(Semaphore::new(CONNECTIONS));
        for pipe in pipes {
            let pipe = Arc::new(pipe);
            let sender = sender.clone();
            let limits = limits.clone();
            let slots = slots.clone();
            let tasks = self.tasks.clone();
            self.accept.push(tokio::spawn(async move {
                loop {
                    pipe.connect().await?;
                    reap_finished(&tasks).await?;
                    let slot = match slots.clone().try_acquire_owned() {
                        Ok(slot) => slot,
                        _ => {
                            pipe.disconnect()?;
                            continue;
                        }
                    };
                    let connection = pipe.clone();
                    let sender = sender.clone();
                    let limits = limits.clone();
                    let (done, completed) = oneshot::channel();
                    let task = tokio::spawn(async move {
                        let deadline = Instant::now() + DEADLINE;
                        let peer = Peer(&connection);
                        let _ =
                            serve_connection(&peer, sender, admin, slot, limits, deadline).await;
                        // DisconnectNamedPipe 会丢弃尚未读取的响应。给客户端一个有界窗口，
                        // 让它读完并关闭，然后才复用该实例。
                        let _ = timeout_at(Instant::now() + DEADLINE, hangup(&peer)).await;
                        let _ = done.send(connection.disconnect());
                    });
                    tasks.lock().expect("control task list poisoned").push(task);
                    completed
                        .await
                        .map_err(|_| invalid("CONTROL_TASK_FAILED"))??;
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
            let _ = request
                .reply
                .send(json!({"event":"command_error","reason":"CONTROL_STOPPING"}));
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
        for task in self
            .tasks
            .lock()
            .expect("control task list poisoned")
            .iter()
        {
            task.abort();
        }
    }
}

/// 读到实际发送者的数据之后再查询其有效 SID，验证前不把请求交给控制协议。
struct Peer<'a>(&'a NamedPipeServer);

impl Stream for Peer<'_> {
    async fn readable(&self) -> io::Result<()> {
        self.0.readable().await
    }
    async fn writable(&self) -> io::Result<()> {
        self.0.writable().await
    }
    fn try_read(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let size = self.0.try_read(buffer)?;
        if size != 0 {
            pipe::check_client(self.0)?;
        }
        Ok(size)
    }
    fn try_write(&self, buffer: &[u8]) -> io::Result<usize> {
        self.0.try_write(buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        admin_client, client,
        framing::{read_line, write_all},
    };
    use super::*;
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
            network: [1; 32],
            public: identity.public(),
            local_operator: true,
        };
        let mut server = Server::bind_pair(&member, Some((&admin, access))).unwrap();

        let unsigned = connect_slots(&admin, true).unwrap();
        let challenge = timeout(DEADLINE, read_line(&unsigned, 512))
            .await
            .unwrap()
            .unwrap();
        assert!(challenge.ends_with(b"\n"));
        write_all(&unsigned, b"{\"op\":\"status\"}\n")
            .await
            .unwrap();
        let denial = timeout(DEADLINE, read_line(&unsigned, 512))
            .await
            .unwrap()
            .unwrap();
        let denial: serde_json::Value = serde_json::from_slice(&denial).unwrap();
        assert_eq!(denial["error"]["code"], "UNAUTHENTICATED");
        assert!(server.receiver.try_recv().is_err());
        drop(unsigned);

        for admin_request in [false, true] {
            let command = r#"{"op":"status"}"#;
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
                assert!(request.bytes.starts_with(command.as_bytes()));
                request.reply.send(json!({"event":"status"})).unwrap();
            };
            let (response, ()) = timeout(DEADLINE, async { tokio::join!(call, respond) })
                .await
                .unwrap();
            assert_eq!(response.unwrap()["event"], "status");
        }
        server.close().await.unwrap();
        assert!(connect_slots(&member, false).is_err());
        let mut restarted = Server::bind_pair(&member, Some((&admin, access))).unwrap();
        restarted.close().await.unwrap();
    }
}
