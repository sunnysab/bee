//! 桥的可执行入口：从 fd 3 接管 systemd 传入的连接，服务到空闲超时。
//!
//! 生产环境里这个进程只由 `bee-apiary@.service` 的 `Accept=yes` 实例拉起，参数全部
//! 使用默认值；三个 socket 路径参数只供本机调试。

use bee_apiary_bridge::{Bridge, BridgeConfig, bee::SocketBee, key, systemd::SystemdUnit};
use std::{
    env,
    os::fd::{FromRawFd, OwnedFd, RawFd},
    os::unix::net::UnixStream,
    path::PathBuf,
    process::ExitCode,
};

const USAGE: &str = "\
用法: bee-apiary-bridge [--member-socket PATH] [--admin-socket PATH] [--admin-key PATH]

由 bee-apiary.socket (Accept=yes) 拉起,从 fd 3 接管已接受的连接。
三个路径参数只用于本机调试,生产环境不需要。";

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
    let config = BridgeConfig {
        member_socket: arguments.member_socket,
        admin_socket: arguments.admin_socket,
        admin_key: arguments.admin_key,
        ..BridgeConfig::default()
    };
    let key = key::load(&config.admin_key);
    let bee = SocketBee::new(config.member_socket.clone(), config.admin_socket.clone());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("无法创建异步运行时: {error}"))?;
    let bridge = Bridge::new(bee, SystemdUnit::bee(), key, config);
    runtime.block_on(async move {
        // `tokio::net::UnixStream::from_std` 要把描述符注册到 reactor，只能在
        // 运行时内部调用；在运行时外调用会 panic 而不是返回错误。
        let stream = adopt(fd)?;
        bridge
            .serve(stream)
            .await
            .map_err(|error| format!("连接处理失败: {error}"))
    })
}

/// 命令行参数；`None` 表示只需要打印用法。
struct Arguments {
    member_socket: PathBuf,
    admin_socket: PathBuf,
    admin_key: PathBuf,
}

impl Arguments {
    fn parse(arguments: impl Iterator<Item = String>) -> Result<Option<Self>, String> {
        let defaults = BridgeConfig::default();
        let mut parsed = Self {
            member_socket: defaults.member_socket,
            admin_socket: defaults.admin_socket,
            admin_key: defaults.admin_key,
        };
        let mut arguments = arguments;
        while let Some(argument) = arguments.next() {
            let target = match argument.as_str() {
                "--member-socket" => &mut parsed.member_socket,
                "--admin-socket" => &mut parsed.admin_socket,
                "--admin-key" => &mut parsed.admin_key,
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

/// 确认 systemd 把已接受的连接放在 fd 3，并返回该描述符。
///
/// `bee-apiary@.service` 用 `Accept=yes` 起实例，systemd 设置 `LISTEN_PID`/
/// `LISTEN_FDS` 并把连接固定放在 fd 3。这里只做所有权与存在性检查，不碰 reactor：
/// 描述符的接管由 [`adopt`] 在运行时内部完成。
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

/// 在运行时内部把 fd 3 变成 tokio 流。
///
/// `tokio::net::UnixStream::from_std` 必须运行在 reactor 里；在没有运行时的线程上
/// 调用它会 panic（"there is no reactor running"），而这里把它变成可诊断的错误。
/// 成功时 `UnixStream` 接管描述符并在 drop 时关闭它；所有权只转移一次。
fn adopt(fd: RawFd) -> Result<tokio::net::UnixStream, String> {
    // 先接管所有权：后面任何一条错误路径都由 `OwnedFd` 关闭描述符，不会泄漏。
    // SAFETY: fd 由 `activated_fd` 确认要由本进程接管，且此前没有别处持有它。
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    if tokio::runtime::Handle::try_current().is_err() {
        return Err("接管 fd 3 需要在 tokio 运行时内进行".to_owned());
    }
    let stream = UnixStream::from(owned);
    stream
        .set_nonblocking(true)
        .map_err(|error| format!("无法把 fd {fd} 设为非阻塞: {error}"))?;
    tokio::net::UnixStream::from_std(stream)
        .map_err(|error| format!("fd {fd} 不是可用的 Unix 套接字: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 回归测试：描述符的接管必须在运行时内完成。
    ///
    /// 旧实现先 `tokio::net::UnixStream::from_std` 再建运行时，`socat` 一连就 panic
    /// （"there is no reactor running"），`apiary.health` 永远没有响应。这里在**没有
    /// 运行时**的测试线程上调用 `adopt`：它必须返回错误而不是 panic；同一路径若被改
    /// 回运行时外转换，这个测试会直接 panic 失败。
    #[test]
    fn adopting_outside_a_runtime_reports_an_error_instead_of_panicking() {
        let (stream, _peer) = UnixStream::pair().expect("Unix socket pair");
        let fd = {
            use std::os::fd::IntoRawFd;
            stream.into_raw_fd()
        };
        assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "测试线程不应有运行时"
        );
        let error = adopt(fd).expect_err("运行时外接管必须失败");
        assert!(error.contains("运行时"), "{error}");
    }

    /// 运行时内接管成功，且接过来的流真的能用：写入的数据从对端读出。
    #[test]
    fn adopting_inside_a_runtime_moves_the_descriptor() {
        use std::io::Read;

        let (stream, peer) = UnixStream::pair().expect("Unix socket pair");
        let fd = {
            use std::os::fd::IntoRawFd;
            stream.into_raw_fd()
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("运行时");
        let mut adopted = runtime.block_on(async { adopt(fd).expect("运行时内接管") });
        runtime.block_on(async {
            use tokio::io::AsyncWriteExt;
            adopted.write_all(b"ping\n").await.expect("写入");
            adopted.flush().await.expect("刷新");
        });

        // 对端是阻塞流；读回来确认描述符确实指向同一个套接字。
        let mut peer = peer;
        peer.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .expect("读超时");
        let mut buffer = [0u8; 5];
        peer.read_exact(&mut buffer).expect("读回写入的数据");
        assert_eq!(&buffer, b"ping\n");
    }
}
