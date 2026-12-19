//! 桥的可执行入口：从 fd 3 接管 systemd 传入的监听套接字，在一个进程内服务所有连接。
//!
//! 生产环境里这个进程只由 `bee-apiary.service` 的 `Accept=no` 实例拉起。

use bee_apiary_bridge::{Bridge, BridgeConfig};
use std::{
    env,
    os::fd::{FromRawFd, OwnedFd, RawFd},
    os::unix::net::UnixListener as StdUnixListener,
    path::PathBuf,
    process::ExitCode,
    sync::Arc,
};
use tokio::task::JoinSet;

const USAGE: &str = "\
用法: bee-apiary-bridge [--registry-dir PATH]

由 bee-apiary.socket (Accept=no) 按需拉起，从 fd 3 接管监听套接字，
在同一进程内并发服务所有客户端连接。路径参数只用于本机调试，生产环境使用默认路径。";

/// 程序入口。
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("bee-apiary-bridge: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let Some(arguments) = Arguments::parse(env::args().skip(1))? else {
        println!("{USAGE}");
        return Ok(());
    };
    let fd = activated_fd()?;
    let config = BridgeConfig::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("无法创建异步运行时: {error}"))?;
    let bridge = Arc::new(Bridge::new(config, arguments.registry_dir));
    runtime.block_on(async move {
        // 监听套接字必须注册到 reactor，只能在运行时内部接管。
        let listener = adopt_listener(fd)?;
        serve_listener(listener, bridge)
            .await
            .map_err(|error| format!("桥接服务失败: {error}"))
    })
}

/// 接受连接并在同一进程内并发服务；最后一个连接结束后返回。
///
/// socket 单元保持监听；下一个连接到来时 systemd 会再次拉起本服务。
async fn serve_listener(
    listener: tokio::net::UnixListener,
    bridge: Arc<Bridge>,
) -> Result<(), String> {
    let (first, _) = listener
        .accept()
        .await
        .map_err(|error| format!("无法接受首个连接: {error}"))?;
    let mut connections = JoinSet::new();
    connections.spawn(serve_connection(bridge.clone(), first));
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted.map_err(|error| format!("无法接受连接: {error}"))?;
                connections.spawn(serve_connection(bridge.clone(), stream));
            }
            finished = connections.join_next(), if !connections.is_empty() => {
                match finished {
                    Some(Ok(())) => {}
                    Some(Err(error)) => eprintln!("bee-apiary-bridge: 连接任务异常终止: {error}"),
                    None => {}
                }
                if connections.is_empty() {
                    return Ok(());
                }
            }
        }
    }
}

async fn serve_connection(bridge: Arc<Bridge>, stream: tokio::net::UnixStream) {
    if let Err(error) = bridge.serve(stream).await {
        eprintln!("bee-apiary-bridge: 连接处理失败: {error}");
    }
}

/// 命令行参数；`None` 表示只需要打印用法。
struct Arguments {
    registry_dir: PathBuf,
}

impl Arguments {
    fn parse(arguments: impl Iterator<Item = String>) -> Result<Option<Self>, String> {
        let mut parsed = Self {
            registry_dir: PathBuf::from("/etc/bee/networks.d"),
        };
        let mut arguments = arguments;
        while let Some(argument) = arguments.next() {
            let target = match argument.as_str() {
                "--registry-dir" => &mut parsed.registry_dir,
                "--help" | "-h" => return Ok(None),
                _ => return Err(format!("未知参数 {argument}\n\n{USAGE}")),
            };
            let value = arguments
                .next()
                .ok_or_else(|| format!("{argument} 缺少路径\n\n{USAGE}"))?;
            *target = PathBuf::from(value);
        }
        Ok(Some(parsed))
    }
}

/// 确认 systemd 把监听套接字放在 fd 3，并返回该描述符。
///
/// `bee-apiary.service` 由 `Accept=no` 的 socket 拉起，systemd 设置 `LISTEN_PID`/
/// `LISTEN_FDS` 并把监听套接字固定放在 fd 3。这里只做所有权与存在性检查，不碰 reactor：
/// 描述符的接管由 [`adopt_listener`] 在运行时内部完成。
fn activated_fd() -> Result<RawFd, String> {
    let pid = env::var("LISTEN_PID")
        .ok()
        .and_then(|value| value.parse::<u32>().ok());
    if pid != Some(std::process::id()) {
        return Err("LISTEN_PID 不指向本进程；请由 bee-apiary.socket 拉起".to_owned());
    }
    if env::var("LISTEN_FDS").ok().as_deref() != Some("1") {
        return Err("需要恰好一个由 systemd 传入的套接字".to_owned());
    }
    // SAFETY: fcntl 只查询 fd 3 的描述符标志，没有指针参数。
    if unsafe { libc::fcntl(3, libc::F_GETFD) } < 0 {
        return Err("fd 3 未打开".to_owned());
    }
    Ok(3)
}

/// 在运行时内部把 fd 3 变成 tokio 监听套接字。
///
/// `tokio::net::UnixListener::from_std` 必须运行在 reactor 里；在没有运行时的线程上
/// 调用它会 panic（"there is no reactor running"），而这里把它变成可诊断的错误。
/// 成功时监听套接字接管描述符并在 drop 时关闭它；所有权只转移一次。
fn adopt_listener(fd: RawFd) -> Result<tokio::net::UnixListener, String> {
    // 先接管所有权：后面任何一条错误路径都由 `OwnedFd` 关闭描述符，不会泄漏。
    // SAFETY: fd 由 `activated_fd` 确认要由本进程接管，且此前没有别处持有它。
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    if tokio::runtime::Handle::try_current().is_err() {
        return Err("接管 fd 3 需要在 tokio 运行时内进行".to_owned());
    }
    let listener = StdUnixListener::from(owned);
    listener
        .set_nonblocking(true)
        .map_err(|error| format!("无法把 fd {fd} 设为非阻塞: {error}"))?;
    tokio::net::UnixListener::from_std(listener)
        .map_err(|error| format!("fd {fd} 不是可用的 Unix 监听套接字: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        os::fd::IntoRawFd,
        os::unix::net::UnixStream,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
        time::Duration,
    };

    fn temporary_listener() -> (StdUnixListener, PathBuf) {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "bee-apiary-bridge-test-{}-{}.sock",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&path);
        let listener = StdUnixListener::bind(&path).expect("绑定测试监听套接字");
        (listener, path)
    }

    /// 回归测试：描述符的接管必须在运行时内完成，不能在运行时外 panic。
    #[test]
    fn adopting_listener_outside_a_runtime_reports_an_error_instead_of_panicking() {
        let (listener, path) = temporary_listener();
        let fd = listener.into_raw_fd();
        assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "测试线程不应有运行时"
        );
        let error = adopt_listener(fd).expect_err("运行时外接管必须失败");
        assert!(error.contains("运行时"), "{error}");
        let _ = std::fs::remove_file(path);
    }

    /// 运行时内接管监听套接字后能接受连接并读写。
    #[test]
    fn adopting_listener_inside_a_runtime_accepts_a_connection() {
        let (listener, path) = temporary_listener();
        let fd = listener.into_raw_fd();
        let client_path = path.clone();
        let client = std::thread::spawn(move || {
            let mut stream = UnixStream::connect(&client_path).expect("连接测试监听套接字");
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("读超时");
            stream.write_all(b"ping\n").expect("客户端写入");
            let mut buffer = [0u8; 5];
            stream.read_exact(&mut buffer).expect("客户端读回");
            assert_eq!(&buffer, b"pong\n");
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("运行时");
        let adopted = runtime.block_on(async { adopt_listener(fd).expect("运行时内接管") });
        runtime.block_on(async {
            let (mut server, _) = adopted.accept().await.expect("接受连接");
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buffer = [0u8; 5];
            server.read_exact(&mut buffer).await.expect("服务端读取");
            assert_eq!(&buffer, b"ping\n");
            server.write_all(b"pong\n").await.expect("服务端写入");
            server.flush().await.expect("服务端刷新");
        });
        client.join().expect("客户端线程");
        let _ = std::fs::remove_file(path);
    }
}
